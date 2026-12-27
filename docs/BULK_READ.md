# Reading a card in bulk

`Mts7BulkApduExchangesFactory` in `simple-bulk-reader` reads a card like `Mts7ApduExchangesFactory` in `simple-reader`, but with all of the commands in one message. It is for a transport where each message takes a while, such as MQTT to a card reader, and for cards which are nearly all alike. The commands themselves are in [the commands which the reader sends](READER_COMMANDS.md).

## The message

The application has been selected, and the response is passed in. The message is always the same, with short lengths, and a new challenge for each read:

1. INTERNAL AUTHENTICATE
2. GET NEXT DATA
3. GET RESPONSE

`Mts7BulkExchange.transceive(commands)` sends it. The card reader sends the card all of the commands, in order and as they are, whatever the card responds, and returns the responses. It need not check anything.

- **The signature comes before the MTB**, as INTERNAL AUTHENTICATE cuts off what the card has left to return. Nothing comes after the MTB, so nothing can cut that off.
- **There is one GET RESPONSE**, so an MTB of up to 512 bytes is read in one message. A card with an MTB of up to 256 bytes has nothing left for it, and answers with an error, which is ignored.

The exchanges are those of `Mts7ApduExchangesFactory` with a card reader without extended length: INTERNAL AUTHENTICATE is last, where `Mts7ApduPayloadsFactory` expects it, and a GET RESPONSE which was not needed is left out.

## If the card does not do as expected

| What happened | What is done |
| --- | --- |
| There is more of the MTB (`61xx`) after the GET RESPONSE | More GET RESPONSE commands, one to a message |
| Any other response to a command which is needed, or none, also if the signature is in parts | The card is read again from SELECT by `Mts7ApduExchangesFactory`, with one command to a message |
| No select application response is passed in | The card is read by `Mts7ApduExchangesFactory`, from SELECT, with one command to a message |
| The select application response is not success, or does not have the application-related data | As above, but going on from that response |

So `Mts7ApduExchangesFactory` decides what is wrong with a card, and who is to blame. A card which is read again may sign twice, and one which does not return its MTB has signed for nothing. An `IOException` from the transport is not followed by another read.

## Verified on real cards

`BulkCardReadingIntegrationTest` reads the card on a connected card reader in bulk, then one command at a time, and compares them:

```
mvn test -pl simple/simple-bulk-reader -am -Dtest=BulkCardReadingIntegrationTest -Dsurefire.failIfNoSpecifiedTests=false -Dmts7.bulk.messageDelay=100
```

These are single runs on 2026-12-28, after SELECT, with a simulated delay of 100 ms for each message. The signature was valid each time.

| Card | MTB | In bulk | One command at a time | GET RESPONSE |
| --- | --- | --- | --- | --- |
| Norway prototype 1 | 242 bytes | 1 message, 199 ms | 2 messages, 291 ms | `6883`, nothing left |
| Fidesmo | 232 bytes | 1 message, 182 ms | 2 messages, 275 ms | `6D00`, nothing left |
| Samtrafiken | 258 bytes | 1 message, 218 ms | 3 messages, 417 ms | `9000`, 2 bytes |

No card of another kind has been read in bulk.
