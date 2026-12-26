# Signet

A single-file PDF e-signing app. Prepare a PDF, place signature / date / text
fields for each recipient, and email everyone a link that opens on any device —
phone included. Watch it come back signature by signature, and read, download
or forward it at any point.

`index.html` is the whole application. There is nothing to build or install.

## How it works

Signers get a **link**, not an attachment.

The obvious design is to email a self-contained HTML page that the signer just
opens. That works on desktop and fails on iPhone: since iOS 13, Apple Mail and
the Gmail app preview HTML attachments through Quick Look / WebView with
**JavaScript disabled**, so the page arrives inert. Asking the signer to save a
data file and feed it back into a web app works, but it costs them seven taps
and a trip through the Files app.

So the app and the document travel separately:

- **The app** is published once at a stable `https://` address.
- **The document** is uploaded to a Supabase project when you press send, and
  each signer gets a private 128-bit link of their own. They tap it, sign, and
  are done.

Everyone can sign at the same time. Nobody waits their turn. A signing link
signs as one person, once: it cannot sign for anybody else, and it cannot
change a signature already made. A view link can only read.

The finished PDF is built in the browser from the server's record each time it
is opened. No signer's device supplies it, so none can substitute one.

### What the backend is for

Three things: holding the document between send and signature, recording the
audit trail, and giving you progress.

Timestamps come from `now()` on the database and IP addresses are read from the
request headers by the database itself — both outside the signer's control,
which is the point of an audit record.

Every table has row-level security on with **no policies**, so direct table
access is denied to everyone, the public anon key included. All access runs
through `security definer` functions keyed by unguessable links, so the key
embedded in the page cannot enumerate anything. Listing what you have sent
needs your passphrase, which is stored hashed, must be at least 16 characters,
and allows ten wrong guesses per address in 15 minutes.

## Setting it up

1. Create a Supabase project. Copy its URL and anon key into the `SB_URL` and
   `SB_KEY` constants near the top of the engine script in `index.html`.
2. Paste `supabase/schema.sql` into the SQL editor. **Type a passphrase where
   it says so near the top, in the editor and not in the file**, then run it.
   You need it to send, and it opens the list of everything you have sent. You
   type it once per device; signers never need it. To change it later, use
   `supabase/set-passphrase.sql`.
3. Publish the folder to any static host. With GitHub Pages: push it, then
   Settings → Pages → Source `Deploy from a branch`, branch `main`, folder `/`.

The app reads its own address from `location`, so the links it writes into your
Gmail message point at the right place automatically. To override that — a
custom domain, say — use *Change this address* in the send dialog.

If you already have Signet running, apply the patches you have not run yet, in
order, instead of re-running the whole schema. Do not go back and re-run an
older one afterwards: it would put old versions of some functions back.

| file | what it adds |
| --- | --- |
| `supabase/patch-01-search-path.sql` | fixes pgcrypto resolution in the security-definer functions |
| `supabase/patch-02-review.sql` | `sg_review`, and signer colour / field counts in `sg_status` — needed for viewing and progress |
| `supabase/patch-03-revoke-internals.sql` | hides the internal functions from the public key |
| `supabase/patch-04-private-links.sql` | private signing links, sign-once, no replaceable final PDF, the document list on every device, a new passphrase — needed for sending |

Links sent before patch 04 keep working in their old form: they can no longer
change a signature that has been made, but someone holding one could still sign
for a person who has not signed yet. For a document where that matters, send it
again.

## Using it

**To send something for signature**

1. Drop a PDF in.
2. Add each recipient's name and email, then place their fields on the page.
   Each person gets their own colour. Up to 12 signers.
3. Signing it yourself is optional — press *I sign this too* only if you want a
   field of your own.
4. *Continue to send* → *Send to N signers*.
5. Press *Email …* once per person: Gmail opens with that person's message
   written and only their own link in it. *Email everyone in one message* is
   quicker, but then everyone holds everyone's link.

**To sign something someone sent you**

Tap the link, then work from the bar at the bottom of the screen: it names the
field you are on (*Field 2 of 5 · Date*), its big button fills that field, and
‹ › walk through the rest. The field it is pointing at is ringed on the page.
Nothing requires hitting a box a few millimetres tall — though tapping the page
still works, and keeps the bar in step.

*Finish* appears, green and full width, once the last required field is done.
On a phone the signed PDF goes to the share sheet; on desktop it downloads.

**Signatures**

Draw, type, or photograph one. On a phone *Draw full screen* hands over the
whole display — turned sideways it gives a strip about the shape of a real
signature line, which is the difference between a signature and a scribble.

Ticking *Remember on this device* stores it locally. After that it goes into
the first signature field in one tap, and the field carries a ✎: tapping it
reopens the chooser with that signature on a **Current** tab, so swapping it —
or forgetting it entirely — is one tap away. Nothing is ever applied that you
cannot change.

The remembered signature never fills an *Initials* field, and drawing a fresh
one mid-document is used for the rest of that document whether or not you
asked to remember it.

**To follow and share a document**

Everything you have sent, from any device, appears under **Your documents** on
the home screen, split into *In progress*, *Completed* and *Archived*. On a new
device press *Show documents sent from my other devices* and enter your
passphrase once. Each row shows how many of the signatures are in; open it to
see exactly who has signed and when.

Three actions, at any stage, plus *Signing links* to get the links back for
whoever has not signed yet:

- **View** — reads the document in the page, signatures and certificate
  included. No download, no share sheet, no second app.
- **Download** — saves the PDF straight to this computer.
- **Email** — either a link that opens the document in a browser (nothing to
  attach), or saves the PDF and opens Gmail for you to attach it.

A document that is still out for signature is rebuilt on the spot from the
original plus whatever has been signed so far. Every page of that copy is
stamped **IN PROGRESS — NOT YET COMPLETE** and its certificate names who has
not signed yet, so a half-signed copy cannot be passed off as the executed one.

*Archive* puts a document away without losing it; *Forget* drops it from this
browser's list only — the document stays on the server and its links keep
working.

**The certificate.** Every finished PDF carries a *Certificate of Completion*
listing the envelope id, the original's SHA-256 fingerprint, each signer with
their email, timestamp, IP, device and consent text, and the server-side event
log up to completion. If a signer corrected their name or email, it also shows
who the document was sent to. It runs to as many pages as it needs.

## Requirements

Needs an internet connection: `pdf.js` and `pdf-lib` come from a CDN, and the
backend is remote. If the libraries cannot be reached the app says so plainly
rather than failing on the first click. Rendering, signing and PDF generation
all happen locally in the browser.

## Limits worth knowing

- Signatures are flattened images stamped into the PDF. This is not a
  cryptographic digital signature (no PKI, no tamper detection); it is the same
  class of evidence as a scanned wet signature plus an audit record.
- A link is a capability: whoever holds a signing link can sign as that person,
  and whoever holds a view link can read and download the document. Send each
  one only to the person it belongs to.
- Your PDF is stored in your Supabase project for as long as you leave it
  there. Delete rows yourself in the SQL editor —
  `supabase/cleanup-test-data.sql` is a starting point.
