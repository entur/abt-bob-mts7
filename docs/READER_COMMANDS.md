# The commands which the reader sends

`Mts7ApduExchangesFactory` in `simple-reader`, and `ProcessorMts7ApduExchangesFactory` in `reader`, which sends the same commands, read a card with four commands, and with GET RESPONSE for the parts of a response. This is which commands they send, with which Le, and what they do with the answers. For who is to blame when a card or a reader goes wrong, see [Who is to blame](WHO_IS_TO_BLAME.md#command-by-command). To read the card in as few messages as possible over a transport where each message takes a while, see [reading a card in bulk](BULK_READ.md).

## Le

Every command is sent with an Le, so that the card returns its data. None is sent without one: SELECT need not return anything, so a card must accept it without Le too, but the reader asks for the File Management Data.

| Command | APDU | Le | Why |
| --- | --- | --- | --- |
| SELECT | `00 A4 04 00 06 A0 00 00 07 81 01 00` | short `00`, up to 256 bytes | for the File Management Data (MTS7 4.1.1). Whether the card supports extended length is not known before its application is selected. Not sent if the platform has already selected the application, and its response is passed to `createCard(..)` |
| GET DATA 6E | `00 CA 00 6E 00` | short `00` | only if the select application response does not have the application-related data, which is short |
| GET NEXT DATA | `00 CC 7F 21 00` | short `00` | the MTB, and the rest of it with GET RESPONSE, unless both the reader and the card support [extended length](#extended-length) |
| GET NEXT DATA | `00 CC 7F 21 00 00 00` | extended `00 00`, up to 65536 bytes | the whole MTB in one response, if both the reader and the card support [extended length](#extended-length), which is optional (MTS7 3.1.4). Sent again with the short Le if the card rejects it with `67 00` |
| INTERNAL AUTHENTICATE | `00 88 00 00 20`, the 32-byte challenge, `00` | short `00` | a signature is at most 256 bytes (RSA 2048) |
| GET RESPONSE | `00 C0 00 00 00 00 00` | extended `00 00` | for the parts of the response to GET NEXT DATA with the extended Le. After `67 00` to it, the short one, for that part and the rest |
| GET RESPONSE | `00 C0 00 00 00` | short `00` | for the parts of the response to any other command |

A short Le of `00` asks for all of the response, up to 256 bytes, and a card may not reject it with `67 00`: a card MUST support response chaining (MTS7 2.1), so what does not fit in one response, it returns in parts. A card may still answer `6C xx`, which asks for the exact Le `xx`. That is the only other Le which the reader sends, and only for that command: the next GET RESPONSE has the Le of the table again.

## Extended length

Extended length is optional, for the card (MTS7 3.1.4) and for the reader: on Android, `IsoDep.isExtendedLengthApduSupported()` says whether the phone supports it. So GET NEXT DATA has an extended Le only if both say that they support it:

- the reader, with `Mts7Exchange.isExtendedLengthSupported()`, which is false unless the exchange says otherwise. On Android: `Mts7Exchange.withExtendedLength(isoDep::transceive, isoDep.isExtendedLengthApduSupported())`.
- the card, with the extended length information (`7F66`) of its application-related data, which says the maximum length of a response APDU. That must be more than 258 bytes: the 256 bytes and the status word of a response to a short Le.

Otherwise a short Le takes as many round trips as an extended Le, or fewer:

- A card which says that its responses are at most 256 bytes, as a Fidesmo or a Norway prototype 1 card does, rejects an extended Le with `67 00`, which costs a round trip.
- A card which says that they are at most 258 bytes, as the card of Samtrafiken does, accepts an extended Le, but returns no more to it than to a short Le: the rest comes with response chaining, as for a short Le.
- A reader which does not support extended length may fail to get a long response, which is not the card's fault.

A card which says that it supports extended length, but rejects the extended Le with `67 00`, gets the command again with the short Le.

### The extended length information (`7F66`)

`7F66` holds two integers, each in its own data object with the tag `02` (INTEGER), in this order: the maximum length of a command APDU, and the maximum length of a response APDU. They are two numbers, not one number in two parts. The reader only uses the second.

| Card | `7F66` | Command APDU | Response APDU |
| --- | --- | --- | --- |
| Samtrafiken | `7F66 08` `02 02 0105` `02 02 0102` | 261 bytes | 258 bytes |
| Fidesmo | `7F66 08` `02 02 0100` `02 02 0100` | 256 bytes | 256 bytes |
| Norway prototype 1 | `7F66 08` `02 02 0100` `02 02 0100` | 256 bytes | 256 bytes |

The lengths of the card of Samtrafiken are those of the longest command and response APDU with short lengths: a header of 4 bytes, Lc, 255 bytes of data and Le make 261, and 256 bytes of data and the status word make 258. [OpenSC](https://git.golem.linux.it/giomba/opensc/commit/2909ba28a98c24f79bf0db987c52cc05ae943332) reads `7F66` the same way. A value which is empty, or too long for an int, is as if the card did not say it.

A card is expected to have one `7F66`, and none of the cards above had more. Of a card which has more, in its application-related data or in more than one of those, the reader and the backend both take each length from the first which has it: the reader when it decides on the Le, and the backend (`Mts7CardEnricher`) for the lengths which it reports, so that the two agree on what the card said.

## The read

```mermaid
flowchart TD
    select["SELECT<br>short Le 00"]
    has6E{"6E in the<br>response?"}
    getData["GET DATA 6E<br>short Le 00"]
    extendedLength{"the reader supports extended length,<br>and 7F66 in 6E says<br>responses of more than 258 bytes?"}
    getNextData["GET NEXT DATA<br>extended Le 00 00"]
    getNextDataShort["GET NEXT DATA<br>short Le 00"]
    internalAuthenticate["INTERNAL AUTHENTICATE<br>32-byte challenge, short Le 00"]
    exchanges(["the exchanges"])

    select --> has6E
    has6E -- yes --> extendedLength
    has6E -- "no, or the card selected the application (61 xx),<br>but rejected GET RESPONSE with 67 00" --> getData
    getData --> extendedLength
    extendedLength -- yes --> getNextData
    extendedLength -- "no, or the card does not say" --> getNextDataShort
    getNextData -- "67 00: no extended length after all" --> getNextDataShort
    getNextData -- "accepted, with GET RESPONSE<br>with extended Le for any parts" --> internalAuthenticate
    getNextDataShort -- "with GET RESPONSE<br>with short Le for any parts" --> internalAuthenticate
    internalAuthenticate --> exchanges
```

Each of these commands is sent as below, and so is each GET RESPONSE. A command which does not end in `90 00` stops the read, apart from the exception for SELECT at the end.

## Sending a command

```mermaid
flowchart TD
    send["send the command"]
    lengths{"response"}
    shortLe["send it again with short Le 00<br>(a GET RESPONSE: and the parts after it)"]
    exactLe["send it again with Le xx"]
    result{"response"}
    getResponse["GET RESPONSE, with the Le of the read:<br>extended or short, never the xx of one part"]
    complete(["the complete response:<br>the parts, and 90 00"])
    card(["the card is to blame"])

    send --> lengths
    lengths -- "67 00 to an extended Le" --> shortLe
    shortLe --> lengths
    lengths -- "6C xx: wrong Le, the exact one is xx" --> exactLe
    exactLe -- "6C xx or 67 00 again:<br>it rejects the Le it asked for" --> card
    exactLe -- "anything else" --> result
    lengths -- "anything else" --> result
    result -- "61 xx: there is more" --> getResponse
    getResponse -- "sent in the same way, at most 256 times" --> send
    result -- "61 xx after 256 GET RESPONSE" --> card
    result -- "90 00" --> complete
    result -- "67 00 to short Le 00: no lengths left,<br>or any other error" --> card
```

A command is sent again with other lengths at most twice: from an extended to a short Le, and then with the Le which the card asks for. A GET RESPONSE which is sent again counts once towards the 256.

The one exception to "the card is to blame" is SELECT: a card which has said `61 xx` to it has selected the application, so if it then rejects GET RESPONSE with `67 00`, to the short Le `00` or to the Le which it asked for, the reader reads on, and gets the application-related data with GET DATA instead (see the read above). Any other failure of SELECT or of its GET RESPONSE, such as `6C xx` again to the Le which the card asked for, means that the application cannot be selected (`UnableToSelectApplicationException`).
