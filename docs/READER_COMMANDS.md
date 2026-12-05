# The commands which the reader sends

`Mts7ApduExchangesFactory` in `simple-reader`, and `ProcessorMts7ApduExchangesFactory` in `reader`, which sends the same commands, read a card with four commands, and with GET RESPONSE for the parts of a response. This is which commands they send, with which Le, and what they do with the answers. For who is to blame when a card or a reader goes wrong, see [Who is to blame](WHO_IS_TO_BLAME.md#command-by-command).

## Le

Every command is sent with an Le, so that the card returns its data. None is sent without one: SELECT need not return anything, so a card must accept it without Le too, but the reader asks for the File Management Data.

| Command | APDU | Le | Why |
| --- | --- | --- | --- |
| SELECT | `00 A4 04 00 06 A0 00 00 07 81 01 00` | short `00`, up to 256 bytes | for the File Management Data (MTS7 4.1.1). Whether the card supports extended length is not known before its application is selected. Not sent if the platform has already selected the application, and its response is passed to `createCard(..)` |
| GET DATA 6E | `00 CA 00 6E 00` | short `00` | only if the select application response does not have the application-related data, which is short |
| GET NEXT DATA | `00 CC 7F 21 00 00 00` | extended `00 00`, up to 65536 bytes | the whole MTB in one response, if the card supports extended length, which is optional (MTS7 3.1.4) |
| GET NEXT DATA | `00 CC 7F 21 00` | short `00` | sent instead if the card rejects the extended Le with `67 00` |
| INTERNAL AUTHENTICATE | `00 88 00 00 20`, the 32-byte challenge, `00` | short `00` | a signature is at most 256 bytes (RSA 2048) |
| GET RESPONSE | `00 C0 00 00 00 00 00` | extended `00 00` | for the parts of the response to GET NEXT DATA with the extended Le. After `67 00` to it, the short one, for that part and the rest |
| GET RESPONSE | `00 C0 00 00 00` | short `00` | for the parts of the response to any other command |

A short Le of `00` asks for all of the response, up to 256 bytes, and a card may not reject it with `67 00`: a card MUST support response chaining (MTS7 2.1), so what does not fit in one response, it returns in parts. A card may still answer `6C xx`, which asks for the exact Le `xx`. That is the only other Le which the reader sends, and only for that command: the next GET RESPONSE has the Le of the table again.

## The read

```mermaid
flowchart TD
    select["SELECT<br>short Le 00"]
    has6E{"6E in the<br>response?"}
    getData["GET DATA 6E<br>short Le 00"]
    getNextData["GET NEXT DATA<br>extended Le 00 00"]
    getNextDataShort["GET NEXT DATA again<br>short Le 00"]
    internalAuthenticate["INTERNAL AUTHENTICATE<br>32-byte challenge, short Le 00"]
    exchanges(["the exchanges"])

    select --> has6E
    has6E -- yes --> getNextData
    has6E -- "no, or the card selected the application (61 xx),<br>but rejected GET RESPONSE with 67 00" --> getData
    getData --> getNextData
    getNextData -- "67 00: no extended length" --> getNextDataShort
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
