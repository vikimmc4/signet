-- Signet backend schema, for a fresh install. (Already running Signet? Run the
-- newest patch instead.)
--
-- Paste this whole file into Supabase → SQL Editor, TYPE A PASSPHRASE on the
-- line below, then Run. At least 16 characters. Type it in the SQL editor
-- only, never in this file: the repo is public.
--
-- Design notes
--   * The tables are fully locked down (RLS on, no policies). Nothing reads or
--     writes them directly. All access goes through the sg_* functions below,
--     which run as the owner and are keyed by unguessable links. So the public
--     anon key in the page cannot be used to enumerate anything.
--   * Each signer has their own link, which can sign as that person, once. A
--     view link can only read. The envelope id by itself opens nothing.
--   * Timestamps come from now() on the database, never from the signer's
--     device clock, and IP addresses are read from the request headers by the
--     database itself. Both are therefore outside the signer's control, which
--     is the whole point of an audit trail.
--   * Sending, and listing what you have sent, needs your passphrase.

begin;

select set_config('signet.new_passphrase', 'TYPE-YOUR-NEW-PASSPHRASE-HERE', true) <> '' as starting;

create extension if not exists pgcrypto with schema extensions;

-- ---------------------------------------------------------------- tables ---

create table if not exists envelopes (
  id            text primary key,
  created_at    timestamptz not null default now(),
  created_ip    text,
  title         text        not null,
  message       text        not null default '',
  sender_name   text        not null,
  sender_email  text        not null,
  pdf_b64       text        not null,   -- the original document
  pdf_sha256    text        not null,   -- fingerprint of the original
  page_count    int         not null,
  doc           jsonb       not null,   -- {signers:[...], fields:[...]}
  status        text        not null default 'sent',   -- sent | signed
  signed_b64    text,                   -- only on documents finished before patch 04
  signed_sha256 text,
  completed_at  timestamptz
);

create table if not exists events (
  id          bigserial primary key,
  envelope_id text        not null references envelopes(id) on delete cascade,
  at          timestamptz not null default now(),
  ip          text,
  kind        text        not null,     -- created | opened | signed
  actor       text,
  user_agent  text,
  detail      jsonb       not null default '{}'::jsonb
);

create index if not exists events_envelope_idx on events(envelope_id, at);

-- Holds the hashed sender passphrase (bcrypt). One row, id = 1.
create table if not exists config (
  id       int primary key default 1,
  key_hash text not null,
  check (id = 1)
);

alter table envelopes enable row level security;
alter table events    enable row level security;
alter table config    enable row level security;
-- Deliberately no policies: direct table access is denied to everyone.

-- ----------------------------------------------------- links & passphrase ---

-- 'legacy'  sent before private links existed: the envelope id is the link
-- 'private' every signer has their own secret link, and the id opens nothing
alter table envelopes add column if not exists link_mode text not null default 'legacy';

-- One row per link. kind 'sign' lets its holder sign as signer_id, once.
-- kind 'view' is read-only.
create table if not exists links (
  token       text primary key,
  envelope_id text not null references envelopes(id) on delete cascade,
  signer_id   text,
  kind        text not null check (kind in ('sign', 'view')),
  check ((kind = 'sign') = (signer_id is not null))
);
create index if not exists links_envelope_idx on links(envelope_id);

-- Wrong passphrases, so that guessing can be cut off.
create table if not exists key_failures (
  at timestamptz not null default now(),
  ip text        not null
);
create index if not exists key_failures_idx on key_failures(ip, at);

alter table links        enable row level security;
alter table key_failures enable row level security;

-- Every envelope has one read-only link, including those already sent.
insert into links (token, envelope_id, kind)
select encode(extensions.gen_random_bytes(16), 'hex'), e.id, 'view'
  from envelopes e
 where not exists (select 1 from links l where l.envelope_id = e.id and l.kind = 'view');

-- ------------------------------------------------------------- internals ---

-- The caller's IP, as seen by the API gateway. The first x-forwarded-for entry
-- can be supplied by the caller, so the gateway's own header is preferred.
create or replace function client_ip() returns text
language sql stable set search_path = public, extensions as $$
  select coalesce(
    nullif(h ->> 'cf-connecting-ip', ''),
    nullif(btrim(split_part(coalesce(h ->> 'x-forwarded-for', ''), ',', 1)), ''))
  from (select nullif(current_setting('request.headers', true), '')::json as h) x
$$;

-- What a link gives access to. No row means it is not a valid link.
create or replace function link_find(p_ref text)
returns table (env_id text, signer text, kind text)
language sql stable security definer set search_path = public, extensions as $$
  select l.envelope_id, l.signer_id, l.kind from links l where l.token = p_ref
  union all
  select e.id, null, 'legacy' from envelopes e
   where e.id = p_ref and e.link_mode = 'legacy'
$$;

-- Null when the passphrase is right, otherwise the reason it was refused. It
-- returns the reason instead of raising, because raising would roll back the
-- record of the failed attempt.
create or replace function key_problem(p_key text) returns text
language plpgsql security definer set search_path = public, extensions as $$
declare
  v_hash text;
  v_ip   text := coalesce(client_ip(), 'unknown');
begin
  select key_hash into v_hash from config where id = 1;
  if v_hash is null then
    return 'Signet is not set up: no sender passphrase has been stored';
  end if;

  -- One attempt at a time per address, or parallel guesses would slip past.
  perform pg_advisory_xact_lock(hashtext('signet-key:' || v_ip));
  if (select count(*) from key_failures
       where ip = v_ip and at > now() - interval '15 minutes') >= 10 then
    return 'Too many wrong attempts from this connection. Wait 15 minutes and try again.';
  end if;

  if crypt(btrim(coalesce(p_key, '')), v_hash) = v_hash then
    delete from key_failures where ip = v_ip;
    return null;
  end if;

  delete from key_failures where at < now() - interval '1 day';
  insert into key_failures (ip) values (v_ip);
  return 'Wrong sender passphrase';
end $$;

-- Run from the SQL editor only. The passphrase opens every document you have
-- sent, so a short one is refused.
create or replace function set_sender_passphrase(p_new text) returns text
language plpgsql security definer set search_path = public, extensions as $$
declare v text := btrim(coalesce(p_new, ''));
begin
  if v = '' or v like 'TYPE-YOUR-%' then
    raise exception 'Type your new passphrase between the quotes first, then run this again';
  end if;
  if length(v) < 16 then
    raise exception 'That passphrase is too short. Use at least 16 characters, for example five or six unrelated words';
  end if;
  insert into config (id, key_hash) values (1, crypt(v, gen_salt('bf', 10)))
  on conflict (id) do update set key_hash = excluded.key_hash;
  delete from key_failures;
  return 'Passphrase saved';
end $$;

-- One line of the sender's document list. The field count per signer matters:
-- someone with no fields can never sign, so they must not count towards
-- "3 of 8 signed".
create or replace function env_row(e envelopes) returns jsonb
language sql stable security definer set search_path = public, extensions as $$
  select jsonb_build_object(
    'id',          e.id,
    'view',        (select l.token from links l
                     where l.envelope_id = e.id and l.kind = 'view' limit 1),
    'title',       e.title,
    'status',      e.status,
    'createdAt',   e.created_at,
    'completedAt', e.completed_at,
    'hasSigned',   e.signed_b64 is not null,
    'signers',     (select jsonb_agg(jsonb_build_object(
                      'id',       s ->> 'id',
                      'name',     s ->> 'name',
                      'email',    s ->> 'email',
                      'color',    s ->> 'color',
                      'isMe',     coalesce((s ->> 'isMe')::boolean, false),
                      'signedAt', s ->> 'signedAt',
                      'fields',   (select count(*)
                                     from jsonb_array_elements(e.doc -> 'fields') f
                                    where f ->> 'signer' = s ->> 'id')))
                    from jsonb_array_elements(e.doc -> 'signers') s))
$$;

-- ------------------------------------------------------------------ API ----

-- These changed shape or are gone. sg_store_signed let anyone holding a link
-- replace the finished PDF; the app now builds it from the locked record.
drop function if exists sg_sign(text, text, jsonb, text, text);
drop function if exists sg_store_signed(text, text, text);
drop function if exists sg_signed(text);

-- Create an envelope. Returns the sender's read-only link and one private
-- link for each person who still has to sign, or {"error": reason}.
create or replace function sg_send(
  p_key          text,
  p_title        text,
  p_message      text,
  p_sender_name  text,
  p_sender_email text,
  p_pdf_b64      text,
  p_pdf_sha256   text,
  p_page_count   int,
  p_doc          jsonb,
  p_user_agent   text
) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare
  v_id   text := encode(gen_random_bytes(16), 'hex');
  v_view text := encode(gen_random_bytes(16), 'hex');
  v_bad  text := key_problem(p_key);
begin
  if v_bad is not null then return jsonb_build_object('error', v_bad); end if;

  insert into envelopes (id, created_ip, title, message, sender_name, sender_email,
                         pdf_b64, pdf_sha256, page_count, doc, link_mode)
  values (v_id, client_ip(), p_title, coalesce(p_message, ''), p_sender_name,
          p_sender_email, p_pdf_b64, p_pdf_sha256, p_page_count, p_doc, 'private');

  insert into links (token, envelope_id, kind) values (v_view, v_id, 'view');
  insert into links (token, envelope_id, signer_id, kind)
  select encode(gen_random_bytes(16), 'hex'), v_id, s ->> 'id', 'sign'
    from jsonb_array_elements(p_doc -> 'signers') s
   where s ->> 'signedAt' is null;

  insert into events (envelope_id, ip, kind, actor, user_agent)
  values (v_id, client_ip(), 'created', p_sender_email, p_user_agent);

  return jsonb_build_object(
    'id', v_id, 'view', v_view,
    'links', (select coalesce(jsonb_object_agg(signer_id, token), '{}'::jsonb)
                from links where envelope_id = v_id and kind = 'sign'));
end $$;

-- A tab still running the previous version of Signet lands here.
create or replace function sg_create(
  p_key text, p_title text, p_message text, p_sender_name text, p_sender_email text,
  p_pdf_b64 text, p_pdf_sha256 text, p_page_count int, p_doc jsonb, p_user_agent text
) returns text
language plpgsql security definer set search_path = public, extensions as $$
begin
  raise exception 'Signet has been updated. Save a draft, reload this page and send it again.';
end $$;

-- Everything the sender has sent, from any device: {"rows": [...]} or
-- {"error": reason}.
create or replace function sg_mine(p_key text)
returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare v_bad text := key_problem(p_key);
begin
  if v_bad is not null then return jsonb_build_object('error', v_bad); end if;
  return jsonb_build_object('rows', (
    select coalesce(jsonb_agg(env_row(e) order by e.created_at desc), '[]'::jsonb)
      from (select * from envelopes order by created_at desc limit 500) e));
end $$;

-- The links of everyone who still has to sign, so the sender can send one
-- again. A document sent before private links has the old form of link.
create or replace function sg_links(p_key text, p_id text)
returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare
  v_bad text := key_problem(p_key);
  e     envelopes;
begin
  if v_bad is not null then return jsonb_build_object('error', v_bad); end if;
  select * into e from envelopes where id = p_id;
  if not found then return jsonb_build_object('error', 'That document is no longer on the server'); end if;

  return jsonb_build_object(
    'title', e.title, 'message', e.message, 'sender', e.sender_name,
    'links', (
      select coalesce(jsonb_object_agg(s ->> 'id',
               case when e.link_mode = 'legacy' then e.id || '&w=' || (s ->> 'id')
                    else (select t.token from links t
                           where t.envelope_id = e.id and t.signer_id = s ->> 'id' limit 1) end), '{}'::jsonb)
        from jsonb_array_elements(e.doc -> 'signers') s
       where s ->> 'signedAt' is null
         and exists (select 1 from jsonb_array_elements(e.doc -> 'fields') f
                      where f ->> 'signer' = s ->> 'id')));
end $$;

-- Fetch an envelope for signing, and record that it was opened.
create or replace function sg_open(p_id text, p_user_agent text)
returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare
  l record;
  e envelopes;
begin
  select * into l from link_find(p_id);
  if not found or l.kind = 'view' then return null; end if;
  select * into e from envelopes where id = l.env_id;

  insert into events (envelope_id, ip, kind, actor, user_agent)
  values (e.id, client_ip(), 'opened', l.signer, p_user_agent);

  return jsonb_build_object(
    'id',         e.id,
    'signerId',   l.signer,
    'title',      e.title,
    'message',    e.message,
    'sender',     jsonb_build_object('name', e.sender_name, 'email', e.sender_email),
    'pdf',        e.pdf_b64,
    'pdfSha256',  e.pdf_sha256,
    'pageCount',  e.page_count,
    'doc',        e.doc,
    'status',     e.status,
    'createdAt',  e.created_at
  );
end $$;

-- Record one signer's field values. The merge happens here, on the server, so
-- a signer cannot overwrite anybody else's signature, and each person signs
-- once: after that their part is fixed.
create or replace function sg_sign(
  p_id         text,
  p_signer_id  text,      -- only consulted for links sent before private links
  p_values     jsonb,     -- {fieldId: value, ...}
  p_consent    text,
  p_user_agent text,
  p_name       text default null,
  p_email      text default null
) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare
  l        record;
  e        envelopes;
  v_who    text;
  v_signer jsonb;
  v_patch  jsonb;
  v_name   text := left(nullif(btrim(coalesce(p_name, '')), ''), 200);
  v_email  text := left(nullif(btrim(coalesce(p_email, '')), ''), 200);
  v_doc    jsonb;
  v_all    boolean;
  v_ip     text := client_ip();
  v_now    timestamptz := now();
begin
  select * into l from link_find(p_id);
  if not found or l.kind = 'view' then
    raise exception 'That signing link is not valid';
  end if;
  v_who := coalesce(l.signer, p_signer_id);

  select * into e from envelopes where id = l.env_id for update;
  v_doc := e.doc;

  select s into v_signer from jsonb_array_elements(v_doc -> 'signers') s
   where s ->> 'id' = v_who;
  if v_signer is null then raise exception 'Unknown signer'; end if;

  if v_signer ->> 'signedAt' is not null then
    -- The same submission arriving twice, because the reply to the first was
    -- lost on the way back, is not an error. Anything different is.
    if exists (
      select 1 from jsonb_array_elements(v_doc -> 'fields') f
       where f ->> 'signer' = v_who and p_values ? (f ->> 'id')
         and p_values -> (f ->> 'id') is distinct from f -> 'value'
    ) then
      raise exception 'You have already signed this document, so it can no longer be changed';
    end if;
    return jsonb_build_object('status', case when e.status = 'signed' then 'signed' else 'partial' end,
                              'doc', v_doc, 'signedAt', v_signer ->> 'signedAt',
                              'ip', v_signer ->> 'ip');
  end if;
  if e.status = 'signed' then raise exception 'This document is already complete'; end if;

  -- A signature must be the image itself. An address pointing elsewhere could
  -- show something different later, or stop the finished PDF being built.
  if exists (
    select 1 from jsonb_array_elements(v_doc -> 'fields') f
     where f ->> 'signer' = v_who and f ->> 'type' in ('signature', 'initials')
       and coalesce(p_values ->> (f ->> 'id'), '') <> ''
       and p_values ->> (f ->> 'id') not like 'data:image/%'
  ) then
    raise exception 'That signature is not an image';
  end if;

  v_doc := jsonb_set(v_doc, '{fields}', coalesce((
    select jsonb_agg(
      case when f ->> 'signer' = v_who and p_values ? (f ->> 'id')
           then f || jsonb_build_object('value', p_values -> (f ->> 'id'))
           else f end
      order by ord)
    from jsonb_array_elements(v_doc -> 'fields') with ordinality t(f, ord)
  ), '[]'::jsonb));

  v_patch := jsonb_build_object('signedAt', v_now, 'ip', v_ip,
                                'agent', p_user_agent, 'consent', p_consent);
  -- A signer may correct their own name or email. Who the sender actually
  -- addressed is kept beside it, and the certificate shows both.
  if (v_name  is not null and v_name  is distinct from v_signer ->> 'name')
  or (v_email is not null and v_email is distinct from v_signer ->> 'email') then
    v_patch := v_patch || jsonb_build_object(
      'name',      coalesce(v_name,  v_signer ->> 'name'),
      'email',     coalesce(v_email, v_signer ->> 'email'),
      'sentName',  coalesce(v_signer ->> 'name', ''),
      'sentEmail', coalesce(v_signer ->> 'email', ''));
  end if;

  v_doc := jsonb_set(v_doc, '{signers}', (
    select jsonb_agg(case when s ->> 'id' = v_who then s || v_patch else s end order by ord)
    from jsonb_array_elements(v_doc -> 'signers') with ordinality t(s, ord)));

  -- Complete once every signer who actually has fields has signed.
  select coalesce(bool_and(s ->> 'signedAt' is not null), true) into v_all
  from jsonb_array_elements(v_doc -> 'signers') s
  where exists (select 1 from jsonb_array_elements(v_doc -> 'fields') f
                where f ->> 'signer' = s ->> 'id');

  update envelopes
     set doc          = v_doc,
         status       = case when v_all then 'signed' else status end,
         completed_at = case when v_all then v_now else completed_at end
   where id = e.id;

  insert into events (envelope_id, ip, kind, actor, user_agent, detail)
  values (e.id, v_ip, 'signed', v_who, p_user_agent,
          jsonb_build_object('consent', p_consent,
                             'fields', (select jsonb_agg(k) from jsonb_object_keys(p_values) k)));

  return jsonb_build_object('status', case when v_all then 'signed' else 'partial' end,
                            'doc', v_doc, 'signedAt', v_now, 'ip', v_ip);
end $$;

-- Status of the envelopes whose links the caller already holds.
create or replace function sg_status(p_ids text[])
returns jsonb
language sql security definer set search_path = public, extensions as $$
  select coalesce(jsonb_agg(env_row(e) order by e.created_at desc), '[]'::jsonb)
  from envelopes e
  where e.id in (select l.env_id from unnest(p_ids) r cross join lateral link_find(r) l)
$$;

-- Everything needed to put a document on screen: the original PDF, the signers
-- and their values, and the status. Documents finished before private links
-- also have a stored final PDF, which is returned instead of the original.
--
-- Deliberately NOT sg_open. Opening is an event that belongs in the audit
-- trail, and the sender glancing at their own document is not a signer
-- opening it. Logging a phantom "opened" here would make the certificate lie.
create or replace function sg_review(p_id text)
returns jsonb
language sql security definer set search_path = public, extensions as $$
  select jsonb_build_object(
    'id',           e.id,
    'title',        e.title,
    'message',      e.message,
    'sender',       jsonb_build_object('name', e.sender_name, 'email', e.sender_email),
    'pdf',          case when e.signed_b64 is null then e.pdf_b64 else null end,
    'pdfSha256',    e.pdf_sha256,
    'pageCount',    e.page_count,
    'doc',          e.doc,
    'status',       e.status,
    'createdAt',    e.created_at,
    'completedAt',  e.completed_at,
    'view',         (select t.token from links t
                      where t.envelope_id = e.id and t.kind = 'view' limit 1),
    'signed',       e.signed_b64,
    'signedSha256', e.signed_sha256
  )
  from link_find(p_id) l join envelopes e on e.id = l.env_id
$$;

-- The audit record used to build the certificate page. It stops at completion,
-- so a finished document's certificate reads the same whenever it is built.
create or replace function sg_events(p_id text)
returns jsonb
language sql security definer set search_path = public, extensions as $$
  select coalesce(jsonb_agg(jsonb_build_object(
           'at', v.at, 'ip', v.ip, 'kind', v.kind, 'actor', v.actor, 'ua', v.user_agent
         ) order by v.at, v.id), '[]'::jsonb)
  from link_find(p_id) l
  join envelopes e on e.id = l.env_id
  join events v on v.envelope_id = e.id
  where e.completed_at is null or v.at <= e.completed_at
$$;

drop function if exists check_key(text);   -- replaced by key_problem

-- --------------------------------------------------------------- grants ----

-- A new function is executable by PUBLIC, and Supabase grants it to anon and
-- authenticated by name as well, so internals must be revoked from all three.
-- The sg_* functions run as the owner, so their own calls still work.
revoke execute on function client_ip()                 from public, anon, authenticated;
revoke execute on function link_find(text)             from public, anon, authenticated;
revoke execute on function key_problem(text)           from public, anon, authenticated;
revoke execute on function set_sender_passphrase(text) from public, anon, authenticated;
revoke execute on function env_row(envelopes)          from public, anon, authenticated;

grant execute on function sg_send(text,text,text,text,text,text,text,int,jsonb,text)   to anon;
grant execute on function sg_create(text,text,text,text,text,text,text,int,jsonb,text) to anon;
grant execute on function sg_mine(text)                                                to anon;
grant execute on function sg_links(text,text)                                          to anon;
grant execute on function sg_open(text,text)                                           to anon;
grant execute on function sg_sign(text,text,jsonb,text,text,text,text)                 to anon;
grant execute on function sg_status(text[])                                            to anon;
grant execute on function sg_review(text)                                              to anon;
grant execute on function sg_events(text)                                              to anon;

select set_sender_passphrase(current_setting('signet.new_passphrase', true));

notify pgrst, 'reload schema';

commit;
