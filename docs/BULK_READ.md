# Reading a card in bulk

`Mts7BulkApduExchangesFactory` in `simple-bulk-reader` (which brings `simple-reader`) reads a card like `Mts7ApduExchangesFactory`, and gets the same exchanges, but sends the commands in as few messages as it can. It is for a transport where each message takes a while and what the card does in between is cheap, such as MQTT between a reader which holds the card and a service which decides what to send, and for cards which are nearly all of the same kind (see [the cards are expected to be alike](#the-cards-are-expected-to-be-alike)). `Mts7BulkInternalAuthenticateFirstApduExchangesFactory`, which extends it, sends INTERNAL AUTHENTICATE first (see [below](#internal-authenticate-first)). This is which commands go in a message, and why. The commands themselves, and what the reader does with the answers, are in [the commands which the reader sends](READER_COMMANDS.md).

## What a message is

`Mts7BulkExchange.transceive(commands)` is one round trip to the side which holds the card. That side sends the card the commands in order, as they are (no GET RESPONSE of its own, and no change to the Le). The first is always sent. Whether another is sent is up to the last response of the card:

| The last response | A GET RESPONSE (INS `C0`) | Any other command |
| --- | --- | --- |
| `9000`: the card has returned all of the response | is left out | is sent |
| `61xx`: there is more | is sent | ends the message: neither it nor the commands after it are sent |
| Anything else | is left out | ends the message |

This is what a reader does which sends one command at a time: it asks for the rest of a response if there is more, and goes on with the next command when it has all of it. The two status words are the only ones which the side which holds the card has to know, and they are the same for every command.

The answer has one response for each command, or `null` for a command which was not sent. For the message `[GET NEXT DATA, GET RESPONSE, INTERNAL AUTHENTICATE]`:

| Card | GET NEXT DATA | GET RESPONSE | INTERNAL AUTHENTICATE |
| --- | --- | --- | --- |
| The MTB is in one response | `9000` | `null` | `9000` |
| The MTB is in two | `61xx` | `9000` | `9000` |
| The MTB is in more than two | `61xx` | `61xx` | `null` |
| The card does not return its MTB | `6A88` | `null` | `null` |

`Mts7BulkExchange.over(Mts7Exchange)` does exactly that, and is the reference for an implementation, and what the tests use.

**A side which cannot hold a command back**, and sends all of them, is not wrong, as the reader checks each response itself. The cards seen so far are read in one message then too. But a card with nothing left to return is sent a GET RESPONSE, which it answers with an error, and a card with more to return than the message asks for is sent INTERNAL AUTHENTICATE too early, and is read again (see [when the plan does not hold](#when-the-plan-does-not-hold)).

**A side which can end the message, but not leave out a command**, such as one where each command has a status word which is expected, follows the rule if a GET RESPONSE is only ever the first command of a message. That is so with `new Mts7BulkApduExchangesFactory(random, 0)`: every response is then expected to be `9000`, and an MTB of more than 256 bytes takes one message more for each 256 bytes.

## The plan

The application is already selected, and its response is passed to `createCard(..)`. It has the application-related data (`6E`, with the extended length information `7F66`) for every card seen so far, so there is no GET DATA. If it has none, or the response is not passed in, the message starts with GET DATA `6E`, or with SELECT.

```
GET NEXT DATA         00 CC 7F 21 00
GET RESPONSE          00 C0 00 00 00                  (if there is more)
INTERNAL AUTHENTICATE 00 88 00 00 20 <challenge> 00
```

- **Short length.** The cards seen so far say that their responses are at most 256 or 258 bytes (see [the `7F66` table](READER_COMMANDS.md#the-extended-length-information-7f66)), so an extended Le gets nothing more than a short one, and a card which says 256 rejects it, which costs a message here. The reader still uses an extended Le where `Mts7ApduExchangesFactory` does: if the exchange says that the reader supports extended length and the select application response which is passed in says that responses can be longer than 258 bytes.
- **A GET RESPONSE, in case there is more.** The MTBs of the cards seen so far are 232 to 259 bytes, which is on both sides of the 256 bytes of a response to a short Le. A card with an MTB of up to 256 bytes returns it to GET NEXT DATA, and is not sent the GET RESPONSE; a card with more says `61xx`, and the rest comes with GET RESPONSE. So one message is enough for both, and for any MTB of up to 512 bytes. Some foreign cards will have a bigger MTB than those seen so far. MTS7 has RSA keys too, and an RSA key or signature is 256 bytes, where one for EC is 64: an emulated card has an MTB of 424 to 483 bytes if either the card or its issuer has an RSA key, which is one message, and of 676 if both do, which is two, or one with another GET RESPONSE in the message (`new Mts7BulkApduExchangesFactory(random, 2)`).
- **INTERNAL AUTHENTICATE last, after the MTB.** It cuts off what the card has left to return, so it is only sent when the card has returned all of its MTB. If the card does not return it, such as with `6A88`, it is **not asked to sign** when the read is bound to fail. That is the order of the sequential read, and `Mts7ApduPayloadsFactory` takes the last exchange to be the authentication. It can also be sent first, which is optimistic, and is tried in the test code (see [INTERNAL AUTHENTICATE first](#internal-authenticate-first)).

### The cards are expected to be alike

The plan is a guess at what the card answers. It is assumed that nearly all of the cards which are read in bulk, 99 % of them, are of the same kind, so that what they answer is known beforehand. The plan is made for those, and nothing is sent only for the sake of the others, as that would cost something for every card.

- **A card which does not do as planned is read too**, and gets the same exchanges, or the same exception, as when it is read one command at a time. It may take more messages than that, and sign twice (see [when the plan does not hold](#when-the-plan-does-not-hold)).
- **The size of the MTB is not expected to be the same.** The cards seen so far are on both sides of 256 bytes, and some foreign cards will have a bigger MTB. So there is a GET RESPONSE in the message for every card, and only those with more to return are sent it. An MTB of more than 512 bytes takes one message more for each 512 bytes, and one signature.
- **Pass in the select application response**, as the rest of the message is planned from it. If SELECT is in the message, the rest is planned for a response as those seen so far.

### INTERNAL AUTHENTICATE first

This is **test code, and not part of the artifact**: `Mts7BulkInternalAuthenticateFirstApduExchangesFactory`, a subclass of `Mts7BulkApduExchangesFactory` in the test sources of `simple-bulk-reader`, is how it was tried, on the emulated cards and on three real ones. The base class has the methods which it overrides, which are package-private, and not part of the API.

`new Mts7BulkInternalAuthenticateFirstApduExchangesFactory(random, speculativeGetResponses)` sends INTERNAL AUTHENTICATE before the MTB, right after SELECT and GET DATA `6E`, which it needs:

```
INTERNAL AUTHENTICATE 00 88 00 00 20 <challenge> 00
GET NEXT DATA         00 CC 7F 21 00
GET RESPONSE          00 C0 00 00 00                  (if there is more)
```

**The exchanges are not in that order.** The plan is replayed through `Mts7ApduExchangesFactory`, which asks for the commands in its own order, GET NEXT DATA, GET RESPONSE, and INTERNAL AUTHENTICATE last. Each response is kept until it asks for the command, so the exchanges are in that order, and are the same as when the card is read one command at a time. `Mts7ApduPayloadsFactory` has what it needs, and the order on the wire is a thing between the factory and the transport.

What it is for. Nothing comes after the MTB, so nothing can cut off what the card has left of it. That makes a difference with a side which [cannot hold a command back](#what-a-message-is): an MTB in more responses than the message asks for is then read with one signature, where the default has to read the card again. With a side which does hold it back, the MTB is not cut off by default either, and the two take the same number of messages for a card which does as is assumed below.

What it costs, and assumes.

- It **assumes that the card returns its MTB after it has signed**. The default does not: the card is asked to sign last, as when it is read one command at a time. The emulated cards return their MTB after signing, and so do all three of the real cards which it has been tried on (see [below](#verified-on-a-real-card)).
- It **assumes that the signature comes in one response**, as it does from every card seen so far (64 bytes). GET NEXT DATA is the next command after INTERNAL AUTHENTICATE, and cuts off the rest of a signature in parts. If the card answers the GET RESPONSE for the rest with an error, it is read again, but if it answers `9000` with nothing in it, the signature is too short, and a valid card fails the verification. The default reads such a card right, as nothing comes after INTERNAL AUTHENTICATE.
- The card is asked to sign **before it is known that it returns its MTB**, so a card which does not (GET NEXT DATA rejected, such as with `6A88`) has its signature counter used for nothing. By default the message ends at GET NEXT DATA, and the card is not asked to sign.
- If the assumption does not hold, or the read fails for another reason after the card has signed, the card is **read again from SELECT, one command to a message, with INTERNAL AUTHENTICATE last**, as when [the plan diverges](#when-the-plan-does-not-hold): a card which does not return its MTB after signing is read, and takes three messages more (and one more signature). If that read fails too, its exception is the one which is thrown, as when the card is read one command at a time, with the first as suppressed. A transport error is not read again.

| What happened | By default | INTERNAL AUTHENTICATE first |
| --- | --- | --- |
| GET NEXT DATA is rejected, such as with `6A88` | 1, and the card was not asked to sign | 1, the card signed, and it is read again from SELECT: 2 more messages if the card rejects it again (then the exception), 3 if it returns its MTB this time |
| The side which holds the card sends everything, and the MTB is in more responses (parts of 100 bytes for 242) | The card has been sent INTERNAL AUTHENTICATE with more to return, and is read again from SELECT: 6 | 2: nothing was sent which cuts off the MTB |

Both are tests in `Mts7BulkInternalAuthenticateFirstApduExchangesFactoryTest`, with the emulated cards, as are those where the two take the same number of messages. A card which does not return its MTB after signing is a wrapper which answers `6A88` to GET NEXT DATA after INTERNAL AUTHENTICATE.

### What it takes

| Card | MTB | one command at a time, after SELECT | in bulk |
| --- | --- | --- | --- |
| Samtrafiken (participant 10) | 258 bytes: 256 and `61 02`, then 2 | GET NEXT DATA, GET RESPONSE, INTERNAL AUTHENTICATE: 3 messages | 1 message |
| Fidesmo (participant 36) | 232 bytes | GET NEXT DATA, INTERNAL AUTHENTICATE: 2 messages | 1 message |
| Norway prototype 1 (participant 71) | 242 bytes | 2 messages | 1 message |

If SELECT has not been done, one command at a time takes one message more, and bulk still one. The card is sent the same commands either way.

### What else was weighed

Messages after SELECT, for a card whose MTB is over 256 bytes (Samtrafiken), and for one whose MTB is up to 256 (Fidesmo, Norway prototype 1):

| Strategy | Over 256 | Up to 256 | |
| --- | --- | --- | --- |
| One command per message, as `Mts7ApduExchangesFactory` over such a transport | 3 | 2 | |
| No GET RESPONSE in the message: `new Mts7BulkApduExchangesFactory(random, 0)` | 2 | 1 | for a side which [cannot leave out a command](#what-a-message-is), and cards with an MTB of up to 256 bytes: nothing is sent which is not needed |
| **One GET RESPONSE (the default)** | **1** | **1** | the card is only sent it if there is more |
| Two GET RESPONSE commands | 1 | 1 | also covers MTBs of up to 768 bytes, none of which has been seen; a longer message, and nothing more for the card |
| A list of the status words which let the message go on, for each command | 1 | 1 | it can say that INTERNAL AUTHENTICATE is not to be sent after `61xx`, but not that a GET RESPONSE is only to be sent after it. So every card is sent the GET RESPONSE, the list needs what each kind of card answers when it has nothing left, and that cannot be told from an error when there was more |
| INTERNAL AUTHENTICATE before the MTB, so that what comes after the MTB cannot do any harm | 1 | 1 | not done by the artifact, and tried in the test code ([INTERNAL AUTHENTICATE first](#internal-authenticate-first)): it assumes that the card returns its MTB after it has signed, and asks it to sign before it is known that it returns it. `Mts7ApduPayloadsFactory` rejects exchanges whose last command is not INTERNAL AUTHENTICATE, so the exchanges are put in the order in which the factory asks for the commands, and not in the one in which they were sent |

With a side which cannot hold a command back, each GET RESPONSE in the message is a command which a card with nothing left answers with an error: the time of one APDU on the card side (5 to 7 ms for the three cards, see [below](#verified-on-a-real-card)), where a message is a round trip over the network. So one is worth it then too.

## Verified on a real card

`BulkCardReadingIntegrationTest` (excluded from the build like the other integration tests: `mvn test -pl simple/simple-bulk-reader -am -Dtest=BulkCardReadingIntegrationTest -Dsurefire.failIfNoSpecifiedTests=false -Dmts7.bulk.messageDelay=100`) reads the card on a reader in bulk, and then one command at a time, and compares them. It was run on 2026-12-16 on three of the cards, each in one message. The GET RESPONSE was sent to every card in all of the runs with INTERNAL AUTHENTICATE last, also to a card which had nothing left, as a side which cannot hold a command back does:

| Card | Command | Answer |
| --- | --- | --- |
| Norway prototype 1 (participant 71, MTB of 242 bytes) | GET NEXT DATA `00 CC 7F 21 00` | `9000`, 242 bytes |
| | GET RESPONSE `00 C0 00 00 00` (not needed) | `6883`, nothing left |
| | INTERNAL AUTHENTICATE | `9000`, 64 bytes |
| Samtrafiken (participant 10, MTB of 258 bytes) | GET NEXT DATA | `6102`, 256 bytes |
| | GET RESPONSE (needed) | `9000`, 2 bytes |
| | INTERNAL AUTHENTICATE | `9000`, 64 bytes |
| Fidesmo (participant 36, MTB of 232 bytes; not the card of the recording: its serial is `000114A55E1EBC`) | GET NEXT DATA | `9000`, 232 bytes |
| | GET RESPONSE (not needed) | `6D00`, nothing left |
| | INTERNAL AUTHENTICATE | `9000`, 64 bytes |

So the Norway prototype 1 card and the Fidesmo card do not mind a GET RESPONSE with nothing left right before INTERNAL AUTHENTICATE, and the Samtrafiken card returns the rest of its MTB to it. A side which follows [the rule](#what-a-message-is) does not send the first two that GET RESPONSE, and so sends all three what they are sent when they are read one command at a time, which the same runs did too. Two of the cards have been read in bulk that way since, on 2026-12-22, each in one message: the Norway prototype 1 card, for which the GET RESPONSE was left out, in 194 ms against 290 ms one command at a time, and the Samtrafiken card, which was sent it, in 218 ms against 414 ms, with each message taking 100 ms. The Fidesmo card has not been yet, but it was sent the same commands in one message when that had no GET RESPONSE (0, below). For all three, the signature is valid (`isVerifiedPrivateKeyPresent()`), and the commands of the exchanges are those of the read one command at a time (SELECT, GET NEXT DATA, GET RESPONSE only for the Samtrafiken card, INTERNAL AUTHENTICATE).

With each message taking 100 ms, in one run each: the Norway prototype 1 card took 220 ms in bulk and 310 ms one command at a time (two messages), the Samtrafiken card 229 ms in bulk and 422 ms one command at a time (three messages), the Fidesmo card 205 ms and 294 ms (two messages). The rest is the time of the card, which is mostly the signature. This is not a benchmark: the delay is simulated, and the reader is on the same machine.

All three were read again on 2026-12-22, in both orders, and answered the same. They were also tried, not by the test, with SELECT in the message, and with 0, 1 and 4 GET RESPONSE commands. It took one message each time, but for the Samtrafiken card with 0, which took two, as its MTB is over 256 bytes. With nothing left, the Norway prototype 1 card answered `6883` to each GET RESPONSE, the Fidesmo card `6D00`, and the Samtrafiken card `6F00`, and all three then signed. Such a GET RESPONSE took them 5 to 7 ms.

The Fidesmo card rejects an extended Le (`6700`), so it was also read as if it had said that it returns longer responses. The message ended at GET NEXT DATA, and the next had it with a short Le: two messages, and one signature.

The test reads whichever card is on the reader. No card of another kind than these three has been read in bulk, nor a card of Samtrafiken with an MTB of up to 256 bytes, but this one also answered `6F00` to a GET RESPONSE right after a SELECT and a GET DATA `6E` which had returned everything. The reader does not depend on what a card answers when it has nothing left: it does not ask for it.

With `-Dmts7.bulk.internalAuthenticateFirst=true` the bulk read is that of `Mts7BulkInternalAuthenticateFirstApduExchangesFactory` (test code), which sends INTERNAL AUTHENTICATE first. Tried on 2026-12-16 on all three of the cards:

| Card | Command | Answer |
| --- | --- | --- |
| Fidesmo (participant 36, MTB of 232 bytes) | INTERNAL AUTHENTICATE | `9000`, 64 bytes |
| | GET NEXT DATA `00 CC 7F 21 00` | `9000`, 232 bytes: **the card returns its MTB after it has signed** |
| | GET RESPONSE | not sent, as GET NEXT DATA did not say that there is more |
| Samtrafiken (participant 10, MTB of 258 bytes) | INTERNAL AUTHENTICATE | `9000`, 64 bytes |
| | GET NEXT DATA | `6102`, 256 bytes: **it returns its MTB after it has signed** |
| | GET RESPONSE | `9000`, 2 bytes: **and the rest of it to a GET RESPONSE after the signature** |
| Norway prototype 1 (participant 71, MTB of 242 bytes) | INTERNAL AUTHENTICATE | `9000`, 64 bytes |
| | GET NEXT DATA | `9000`, 242 bytes: **it returns its MTB after it has signed** |
| | GET RESPONSE | not sent, as GET NEXT DATA did not say that there is more |

One message for each, with each message taking 100 ms, in one run each: the Fidesmo card 198 ms against 293 ms for the read one command at a time (two messages), the Samtrafiken card 223 ms against 417 ms (three messages), the Norway prototype 1 card 216 ms against 309 ms (two messages). All three verify, and the commands of the exchanges are those of the sequential read, with INTERNAL AUTHENTICATE last. The signature counter went up by two for each, so none was read again. A card which does not return its MTB after signing has not been seen, so that read (see above) is only tried with a wrapper around an emulated card.

The Samtrafiken card often fails to power up the first time it is connected with (`pcscd` logs "Card absent or mute", and `connect()` fails with `SCARD_E_PROTO_MISMATCH`), so `ExternalReaderCardFactory` tries the connection again, once a second, until its timeout.

## How the exchanges are the same as when reading one command at a time

The plan is only a guess at what the sequential factory will ask for. The factory itself reads the card: `Mts7BulkApduExchangesFactory` (and `Mts7BulkInternalAuthenticateFirstApduExchangesFactory` in the test code, which extends it) hands it the responses to the planned commands, one at a time, as it asks for the commands (`Pipeline` in the source). So the exchanges, and the exceptions, and who is blamed for what, are those of `Mts7ApduExchangesFactory`, and there is no second copy of those rules. One thing is up to the plan: the MTB is asked for with a short Le if the response which says whether extended length is useful is in the same message, and the exchanges are then those of a reader which does not support extended length. A command which it does not ask for, such as the GET RESPONSE of a card whose MTB came in one response, is left out. `Mts7BulkApduExchangesFactoryTest` reads each card of the table both ways, and compares the exchanges command by command and response by response, and verifies the card from them.

## When the plan does not hold

Each of these is a test in `Mts7BulkApduExchangesFactoryTest`, with a card of the emulator, unless it says otherwise.

| What happened | What is done | Messages |
| --- | --- | --- |
| The card says that there is more after the GET RESPONSE (an MTB of more than 512 bytes, or a card which returns less in each response, such as parts of 100 bytes for an MTB of 242) | The message ends, so INTERNAL AUTHENTICATE does not cut off the rest of the MTB. The next has the GET RESPONSE which the factory asks for, one more in case there is still more, and INTERNAL AUTHENTICATE after it | 2, and one for each two parts after the fourth |
| `6Cxx`: the card asks for another Le | The message ends. The next has the command with the Le which the factory sends it with (`00 CC 7F 21 F2`), and what was planned after it | 2 |
| `6700` to an extended Le, from a card which says that it returns long responses | The message ends. The next has the command with a short Le, and the GET RESPONSE after it too, as the factory goes on with a short Le for that | 2, for an MTB of up to 512 bytes |
| `6700` to a short Le | There is no other length. The card is blamed, as it is when it is read one command at a time, and it was not asked to sign | 1 |
| GET NEXT DATA is rejected, such as with `6A88` | The message ends, so INTERNAL AUTHENTICATE is not sent, and the read fails with the exception which the sequential read throws | 1 |
| The card says that there is more (`61xx`), and then does not return it, but answers the GET RESPONSE with an error | As above: the card is not asked to sign | 1 |
| The select application response is not passed in | SELECT goes first in the message, and the rest is planned for a response as those seen so far, which has the application-related data | 1 |
| The select application response has no application-related data | GET DATA `6E` goes first in the message | 1 |
| SELECT or GET DATA `6E` goes first in the message, and is answered in parts (`61xx`) | The message ends. The next has the GET RESPONSE which the factory asks for, one more in case there is still more, and all of what was planned after it | 2, and one for each two parts after the third |
| The select application response which is passed in is in parts (`61xx`) | The card is read one command to a message | one for each command |
| SELECT or GET DATA `6E` goes first in the message, and its response says that extended length is useful, to a reader which supports it | The card has been asked for its MTB with a short Le by then, and the read goes on with that, which every card supports. A card which fails with it all the same is read again, one command to a message, with an extended Le | 1 for an MTB of up to 512 bytes |
| SELECT goes first in the message, and its response has no application-related data | The factory asks for GET DATA `6E`, which was not sent, and by then INTERNAL AUTHENTICATE is: see the last row. **Not solved**: it would take a command more for every card. Passing in the select application response avoids it. No card seen so far does this | 1 and one for each command |
| The side which holds the card ends the message where it should leave out the GET RESPONSE | INTERNAL AUTHENTICATE goes in the next | 2 |
| The side which holds the card sends everything, or leaves out a command which was needed, so the card is sent a command too early, such as INTERNAL AUTHENTICATE when there is more of its MTB | It is not known which state the card is in. The card is read again, from SELECT, one command to a message, and the signature counter has gone up by one more | 1 and one for each command |
| The side which holds the card sends everything, and the card does not sign after a GET RESPONSE with nothing left | The read fails, and the card is blamed, although it is read one command at a time. **Not solved**: it answers as a card which does not sign at all. It is read with `new Mts7BulkApduExchangesFactory(random, 0)`, which has no GET RESPONSE in the message. No card seen so far does this | 1, and the read fails |

## What this does not do

- It does not speak MQTT: a `Mts7BulkExchange` is the contract, and an implementation is a message to the side which holds the card, and the answer to it.
- `ProcessorMts7ApduExchangesFactory` in `reader`, which sends the same commands as `Mts7ApduExchangesFactory` and processes the responses as they come, has no bulk counterpart.
