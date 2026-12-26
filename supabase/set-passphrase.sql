-- Change your sender passphrase.
--
-- Run this in Supabase → SQL Editor. Type the passphrase there, in the browser,
-- never in this file: the repo is public. At least 16 characters; five or six
-- unrelated words is ideal.
--
-- It is needed to send, and it opens the list of everything you have sent.
-- Signet asks for it once per device. Signers never need it.

select set_sender_passphrase('TYPE-YOUR-NEW-PASSPHRASE-HERE');
