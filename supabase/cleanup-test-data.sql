-- Remove throwaway envelopes left behind by setup and testing.
-- Supabase → SQL Editor. Run STEP 1 on its own and read it first.
--
-- Deleting an envelope cascades to its audit events. There is no undo and no
-- backup of either. An earlier version of this file deleted by title, with
-- "Rental Agreement" and "Tenancy Agreement" on the list — names a real
-- document of yours could easily share. Deleting by id cannot misfire.


-- ============================================================= STEP 1 ======
-- Look at what is actually there. Nothing is deleted by this.

select
  id,
  title,
  status,
  created_at::date                                   as created,
  jsonb_array_length(doc -> 'signers')               as signers,
  (select count(*) from jsonb_array_elements(doc -> 'signers') s
    where s ? 'signedAt' and s ->> 'signedAt' is not null) as signed,
  signed_b64 is not null                             as has_final_pdf,
  pg_size_pretty(length(pdf_b64)::bigint)            as size
from envelopes
order by created_at;


-- ============================================================= STEP 2 ======
-- Copy the ids of the rows you want gone from STEP 1 into this list, then run
-- it. Keep the quotes and commas. An id that is not in the table is ignored.

-- delete from envelopes
-- where id in (
--   'paste-an-id-here',
--   'and-another'
-- );


-- ============================================================= STEP 3 ======
-- Confirm what survived.

-- select id, title, status, created_at::date from envelopes order by created_at;


-- ----------------------------------------------------------- bulk option --
-- Only if STEP 1 shows the old test rows are all unsigned and all older than
-- your first real document. Set the date to the day you started real use —
-- everything created before it that nobody ever signed goes.
--
-- Run the select first. If its output is exactly what you want gone, change
-- the word "select *" to "delete" and run it again.

-- select * from envelopes
-- where created_at < date '2026-01-01'          -- <<< set this
--   and status = 'sent'
--   and signed_b64 is null
--   and not exists (
--     select 1 from jsonb_array_elements(doc -> 'signers') s
--     where s ->> 'signedAt' is not null
--   );
