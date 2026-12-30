# Image Geolocation and Forensics

Scope: placing a public photo or video in space and time and judging whether it is what it claims. Deliverable: a
graded location claim with its reasoning, or "not locatable from this material". Source handling is
`references/people-and-social.md`; a claim identifying a private residence or a person's routine goes to the
operator first (`references/attribution-and-opsec.md`, legal and privacy).

## Method, in order

1. **Preserve and fingerprint.** Save the public copy as evidence, record its source URL, capture date and
   sha256. Run the reverse-image engines (Google Lens, Bing Visual Search, Yandex Images, TinEye); the earliest
   hit dates the image, and an older copy is the first contradiction check.
2. **Metadata.** `exiftool -a -u -g1 <file>`: GPS tags, capture time, device model, software. Social platforms
   strip most of it; a surviving tag is grade B at best, since it can be edited. Missing metadata is the normal
   case, not a signal.
3. **Inventory features, widest to narrowest** and write each as an observation, not a conclusion:
   - *Region*: driving side, script and language on signs, plate formats, road-marking colours, bollard and utility
     pole styles, architecture, vegetation, soil colour, terrain, sun angle for hemisphere.
   - *Place*: business names, street signs, house numbers, transport livery, bridge or tower shape, skyline,
     ridgeline, rail gauge and electrification, shoreline.
   - *Time*: shadow length and direction, foliage and snow state, lights on or off, weather, event banners,
     vehicle models, construction stages visible in other imagery.
4. **Search narrow, verify wide.** Use the narrow features to search a map (Overpass Turbo over OpenStreetMap for
   "a pharmacy within 50 m of a rail crossing and a church", Google Maps and Street View, Mapillary,
   Wikimapia, national map portals, Wikimedia Commons categories), then confirm the candidate by matching *every*
   inventoried feature, not the first three.
5. **Satellite and chronolocation.** Compare the candidate against dated satellite imagery (Sentinel Hub / Copernicus
   Browser for free multi-date optical imagery, historical imagery layers in Google Earth) to date construction and
   vegetation. With a vertical object and its shadow, SunCalc gives the sun azimuth and elevation per date and
   time; solve for the time window, and state the uncertainty of the shadow measurement.
6. **Grade and write.** A location is *Confirmed* when two independent feature classes (for example a unique
   building outline and a street layout) match the candidate and nothing contradicts it; *Likely* when the region
   and the place class match but a feature is unverified; otherwise *Unresolved* with the candidates listed.

## Forensics: is the image what it claims?

- **Provenance first.** Earliest appearance, uploader history and the account's other media beat any pixel analysis.
- **Manipulation checks** are indicators, not proof: inconsistent shadows and reflections, repeated texture, edge
  halos, mismatched noise or compression between regions (error-level analysis tools such as FotoForensics-class
  sites show differences that benign re-saves also cause). Report "inconsistent with a single capture" with the
  specific observation.
- **Generated or edited imagery**: check provenance data where present (C2PA content credentials), then the
  usual tells (hands, text, repeated patterns, impossible geometry). A detector's score is one weak signal; never
  the only basis for a claim.
- **Video**: take stills at the frames with the most identifiable features, check audio for language and
  ambient sound, and verify the date through the upload trail; the platform's displayed date is the upload date.

## What stays out

- Locating the subject's home, workplace shifts or movements as a *finding about the person* when the brief asks
  about an organisation: the dossier states that such material is derivable from public imagery (the exposure),
  with a count, not the address.
- Contacting the photographer or poster, asking a community for help identifying a place, or posting the image to
  crowd-geolocation forums: each discloses the subject of the engagement to third parties and is an operator call.

## Next steps

- Location claim graded → `references/collection-cycle-and-grading.md` for the grade line, then
  `references/attribution-and-opsec.md` for the confidence label and privacy check.
- A person identified from the scene → two independent links before attribution
  (`references/subject-footprinting.md`).
