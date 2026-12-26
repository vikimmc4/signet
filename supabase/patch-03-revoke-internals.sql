-- Signet patch 03 — actually revoke the internal functions
--
-- Paste into Supabase → SQL Editor → Run. Safe to re-run.
--
-- The schema tried to hide the two internal helpers with
--
--     revoke execute on function check_key(text) from anon, authenticated;
--
-- which does nothing. Postgres grants EXECUTE on a new function to PUBLIC by
-- default, and anon inherits that. Revoking from anon by name leaves the
-- PUBLIC grant standing, so both functions stayed callable with the anon key
-- that is published in the page.
--
-- check_key was the one that mattered: it is a passphrase oracle. A tiny
-- request per guess, "Wrong sender passphrase" on a miss and success on a
-- hit, with none of the cost of posting a whole PDF to sg_create. Measured
-- from a home connection before this patch: about 1.2 guesses a second
-- serially, and nothing stops a few hundred connections at once.
--
-- client_ip() only ever returned the caller's own IP, so it leaked nothing,
-- but it was never meant to be reachable either.
--
-- The sg_* functions are unaffected. They are SECURITY DEFINER and run as the
-- owner, who keeps EXECUTE, so their internal calls to both helpers still work.

revoke execute on function check_key(text) from public, anon, authenticated;
revoke execute on function client_ip()     from public, anon, authenticated;

-- Belt and braces: stop future functions in this schema from being granted to
-- PUBLIC on creation, so the same mistake cannot repeat.
alter default privileges in schema public revoke execute on functions from public;
