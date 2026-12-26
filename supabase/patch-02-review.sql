-- Signet patch 02 — reading your own documents back
--
-- Paste this whole file into Supabase → SQL Editor → Run. Safe to re-run.
--
-- Two changes:
--
--   1. sg_review(id) — hand the sender back everything needed to put a
--      document on screen: the original PDF (or the finished one, if it
--      exists), the signers and their field values, and the status. It is
--      deliberately NOT sg_open: opening is an event that belongs in the
--      audit trail, and the sender looking at their own document is not a
--      signer opening it. Logging a phantom "opened" every time you glance
--      at a document would make the certificate a liar.
--
--      Only one of the two PDFs is ever returned, so the payload stays the
--      size of a single document.
--
--   2. sg_status — now also reports each signer's colour, whether they are
--      the sender, and how many fields are theirs. A signer with no fields
--      can never sign, so they must not count towards "3 of 8 signed".

create or replace function sg_review(p_id text)
returns jsonb
language sql security definer set search_path = public, extensions as $$
  select jsonb_build_object(
    'id',           id,
    'title',        title,
    'message',      message,
    'sender',       jsonb_build_object('name', sender_name, 'email', sender_email),
    'pdf',          case when signed_b64 is null then pdf_b64 else null end,
    'pdfSha256',    pdf_sha256,
    'pageCount',    page_count,
    'doc',          doc,
    'status',       status,
    'createdAt',    created_at,
    'completedAt',  completed_at,
    'signed',       signed_b64,
    'signedSha256', signed_sha256
  )
  from envelopes where id = p_id
$$;

create or replace function sg_status(p_ids text[])
returns jsonb
language sql security definer set search_path = public, extensions as $$
  select coalesce(jsonb_agg(jsonb_build_object(
           'id',          id,
           'title',       title,
           'status',      status,
           'createdAt',   created_at,
           'completedAt', completed_at,
           'hasSigned',   signed_b64 is not null,
           'signers',     (select jsonb_agg(jsonb_build_object(
                             'id',       s ->> 'id',
                             'name',     s ->> 'name',
                             'email',    s ->> 'email',
                             'color',    s ->> 'color',
                             'isMe',     coalesce((s ->> 'isMe')::boolean, false),
                             'signedAt', s ->> 'signedAt',
                             'fields',   (select count(*)
                                            from jsonb_array_elements(doc -> 'fields') f
                                           where f ->> 'signer' = s ->> 'id')))
                           from jsonb_array_elements(doc -> 'signers') s)
         ) order by created_at desc), '[]'::jsonb)
  from envelopes where id = any(p_ids)
$$;

grant execute on function sg_review(text)   to anon;
grant execute on function sg_status(text[]) to anon;
