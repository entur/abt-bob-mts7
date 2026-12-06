# mtb
Mobile Ticket Bundle (MTB) as defined in MTS1: data structures, parser and writer.

Depends only on `api`, so it can be used by issuers as well as by readers. The parser is permissive, as MTS1 asks of
decoders, while the writer produces definite length CBOR, so that the encoded MTB is stable byte for byte. The tests check that what the
writer writes conforms to MTS1 strictly, also to what MTS1 only recommends, with `MobileTicketBundleValidator` in the test sources.
