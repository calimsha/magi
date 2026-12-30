# Email Headers, Documents and Phone Numbers

Scope: three artefacts read offline from the copy in `/workspace/evidence/`: a message supplied by the brief or a
public source, a public document, a phone number. None is opened, fetched or dialled in a way the subject can
observe. Grade each finding (`references/collection-cycle-and-grading.md`).

## Email headers

Input: a raw message (`.eml` or "show original" text) provided by the operator or published by a public source.
Open it as text: rendering in a mail client or browser loads remote images and links and tells the sender you read
it (no HTML view, no link or attachment opened).

Read in this order:

1. **`Received:` chain, bottom to top.** The bottom hop is closest to the sender. Hops are written by the relaying
   servers; only those added by servers the recipient's organisation runs are trustworthy. Note the first hop
   inside the recipient's boundary and treat everything below it as claimed.
2. **Time zone and clock sequence.** Timestamps that run backwards between hops, or a zone offset that does not
   fit the claimed origin, are findings about the message or the relay.
3. **Authentication results.** `Authentication-Results:` (written by the receiver), `Received-SPF:`,
   `DKIM-Signature:` (the `d=` domain and `s=` selector) and the DMARC verdict. `From:` domain, `d=` domain and the
   envelope `Return-Path:` domain agreeing is alignment; a mismatch is a lead for spoofing or a third-party sender.
   A DKIM signature is verified against the selector's public key (`<s>._domainkey.<d>` TXT): reading that record
   asks the signer's DNS, so take it from passive DNS or the operator.
4. **Origin hints.** `X-Originating-IP`, `X-Mailer`/`User-Agent`, `Message-ID` (its domain part often names the
   sending software or tenant), `X-MS-Exchange-*` and `X-Google-*` headers (tenant IDs identify a Microsoft or
   Google workspace: a subject-infrastructure fact). A webmail-provider IP is the provider's, not the sender's.
5. **Threading.** `In-Reply-To` and `References` ties messages to a conversation and to other message IDs.

Headers place a message at relays, not a person at a keyboard. Write "the message
passed relay R at T per header H" rather than "sent from".

## Document metadata

Input: a public PDF, Office file or image obtained from a public copy: a search-engine cache, an archive capture,
a mirror or a third-party post. Fetching the file from the subject's own site is `active-interaction`
(`references/people-and-social.md`).

```bash
exiftool -a -u -g1 <file> > /workspace/evidence/<file>.exif.txt      # all tags, grouped
pdfinfo <file.pdf>; pdfinfo -meta <file.pdf>                         # producer, creator, dates, XMP
exiftool -ee -a -G1 <file.docx>                                      # Office: author, last-modified-by, template, revision
unzip -l <file.docx>                                                 # Office files are zip: comments.xml, docProps/, custom XML
```

Record, with the tool and version in the header: author and last-modified-by (account names, often the
organisation's username scheme), the application and version (patch-level hints), creation and modification
dates, template and file-path strings (internal server and share names), printer and software IDs, embedded
thumbnails and GPS tags, tracked changes and comments, hidden text and revision history.

- Metadata is claimed by whichever software last saved the file and can be removed or forged: grade it no higher
  than C unless a second source agrees.
- An internal username scheme (`jsmith`, `john.smith`) recovered here confirms the email pattern guess in
  `references/subject-footprinting.md` only through a second link.
- Work on a copy; the evidence file keeps the source's original bytes. Strip nothing from the original.
- Personal data of third parties named in comments or author fields is recorded as existence, not itemised
  (`references/attribution-and-opsec.md`).

## Phone numbers

Parse and classify offline before any lookup:

```python
import phonenumbers
from phonenumbers import carrier, geocoder, timezone, number_type
n = phonenumbers.parse("+442079460123", None)
phonenumbers.is_valid_number(n), geocoder.description_for_number(n, "en"), timezone.time_zones_for_number(n), number_type(n)
```

The library gives validity, country or area, original-allocation carrier, number type and time zones; none is an
identity. Ported numbers make the carrier stale; VoIP numbers say little about location.

Passive sources: public business listings and filings, the organisation's contact pages through archives, breach
and paste corpora the brief authorises, and public reverse-lookup directories where the ROE permits people search.
Cross-check each hit against a primary source; brokers concatenate stale numbers (`references/people-and-social.md`).

What is subject-directed interaction and therefore `active-interaction`, never done here:

- calling, texting or missed-calling the number, including caller-ID or spoof-test calls;
- saving the number to a phone or messaging app to read its profile photo, name, status or "last seen";
- checking the number against a messaging app's registration or "contact discovery" feature;
- password-recovery or sign-up flows that confirm the number's account on a service.

A number that connects the subject to an account through a breach corpus is a link graded by that corpus
(`references/breach-credential-exposure.md`), and the number goes into the dossier as the last four digits where
the brief limits personal data.

## Next steps

- A message's tenant, domain or sending service found → footprinting for that domain
  (`references/subject-footprinting.md`)
- An author name or username scheme found → people and social surface (`references/people-and-social.md`)
- A photo or image inside a document → `references/geolocation-and-imagery.md`
