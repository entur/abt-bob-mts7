# Reading a card in bulk

`Mts7BulkApduExchangesFactory` in `simple-bulk-reader` (which brings `simple-reader`) reads a card like `Mts7ApduExchangesFactory`, and gets the same exchanges, but sends the commands in as few messages as it can. It is for a transport where each message takes a while and what the card does in between is cheap, such as MQTT between a card reader and a service which decides what to send, and for cards which are nearly all of the same kind (see [the cards are expected to be alike](#the-cards-are-expected-to-be-alike)). This is which commands go in a message, and why. The commands themselves, and what the reader does with the answers, are in [the commands which the reader sends](READER_COMMANDS.md).

## What a message is

`Mts7BulkExchange.transceive(commands)` is one round trip to the card reader. The message is a list of commands (`Mts7BulkCommand`), each optionally with the status which the card is expected to respond with. The card reader sends the card the commands in order, as they are (no GET RESPONSE of its own, and no change to the Le). If the card responds with another status than the expected one, the card reader **stops**: the commands after it are not sent.

For the message `GET NEXT DATA (expected: 9000), INTERNAL AUTHENTICATE`:

| Card | GET NEXT DATA | INTERNAL AUTHENTICATE |
| --- | --- | --- |
| The MTB is in one response | `9000` | is sent |
| The MTB is in more than one | `61xx` | is not sent |
| The card does not return its MTB | `6A88` | is not sent |

It is up to the factory what is expected. The card reader compares two numbers, and need not know anything about the card or the commands. The expected status is all of the status word, so a command has none if that is not known: a card with more to return says how much (`61xx`).

### What the card readers do

Not every card reader can check a status, and one which can may not return a response which is not as expected. All of them read a card which does as expected in one message. What differs is the other cards:

| If a response is not as expected, the card reader | The factory |
| --- | --- |
| stops, and returns the response. This is the reference, `Mts7BulkExchange.over(Mts7Exchange)`, and what the tests use | goes on from there in the next message. The card is sent what it is sent when it is read one command at a time |
| stops, but does not return the response | reads the card again if it needs that response, from SELECT, and one command to a message |
| goes on, and returns every response, as one which is sent commands without an expected status | reads the card again if it was sent a command too early. The card then signs twice |
| goes on, but does not return the response | the same. Such a card reader is better off without the expected status, as it then returns every response |

The factory goes by the responses, so it need not be told which kind of card reader it is. That takes one thing of a card reader which goes on: it **must return the responses to the commands after the one which was not as expected**, as they say that those commands were sent.

[HWB](https://github.com/entur/hwb/tree/main/specifications/validators/nfc/apdu) has an expected status for each command (`expStatus`), which can be empty, and the frame of a response with another status is empty. It does not say whether the commands after it are sent. It also describes the status as the first bytes of the response, which it is for native DESFire, where it is the last two for ISO 7816. So ask the supplier of the card reader about both.

## The plan

The application is already selected, and its response is passed to `createCard(..)`. It has the application-related data (`6E`, with the extended length information `7F66`) for every card seen so far, so there is no GET DATA. If it has none, or the response is not passed in, the message starts with GET DATA `6E`, or with SELECT.

```
GET NEXT DATA         00 CC 7F 21 00                   expected: 9000
INTERNAL AUTHENTICATE 00 88 00 00 20 <challenge> 00
```

- **INTERNAL AUTHENTICATE last, and only if the card has returned all of its MTB.** It cuts off what the card has left to return. If the card does not return its MTB, such as with `6A88`, it is **not asked to sign** when the read is bound to fail. That is the order of the sequential read, and `Mts7ApduPayloadsFactory` takes the last exchange to be the authentication. It can also be sent first, which is optimistic, and is tried in the test code (see [INTERNAL AUTHENTICATE first](#internal-authenticate-first)).
- **The last command has no expected status.** There is nothing after it to hold back, and its response is needed whatever it is, as it says why a card does not sign.
- **Short length.** The cards seen so far say that their responses are at most 256 or 258 bytes (see [the `7F66` table](READER_COMMANDS.md#the-extended-length-information-7f66)), so an extended Le gets nothing more than a short one, and a card which says 256 rejects it, which costs a message here. The reader still uses an extended Le where `Mts7ApduExchangesFactory` does: if the exchange says that the reader supports extended length and the select application response which is passed in says that responses can be longer than 258 bytes.
- **No GET RESPONSE, by default.** A response to a short Le is at most 256 bytes, and the rest comes with GET RESPONSE. How many of those there are in the message is up to which cards are read, which is next.

### The cards are expected to be alike

The plan is a guess at what the card answers. It is assumed that nearly all of the cards which are read in bulk, 99 % of them, are of the same kind, so that what they answer is known beforehand. The plan is made for those, and nothing is sent only for the sake of the others, as that would cost something for every card.

What the factory has to be told is how long the MTB of nearly all of the cards is. Those of the cards seen so far are on both sides of the 256 bytes of a response:

| Nearly all of the cards have an MTB of | Factory | Message |
| --- | --- | --- |
| up to 256 bytes, as Norway prototype 1 (242) and Fidesmo (232) | `new Mts7BulkApduExchangesFactory()` | GET NEXT DATA (`9000`), INTERNAL AUTHENTICATE |
| 257 to 512 bytes, as Samtrafiken (258) | `new Mts7BulkApduExchangesFactory(random, 1)` | GET NEXT DATA, GET RESPONSE (`9000`), INTERNAL AUTHENTICATE |

There is no message which is the best for both, as a card reader cannot leave out a command from the middle of a message. A card which has returned all of its MTB answers GET RESPONSE with an error, so a card reader which checks the status stops there, and INTERNAL AUTHENTICATE goes in another message. This is how many messages it takes after SELECT, where one command at a time takes 2 and 3 (`testMessagesAndSignaturesForEachCardReader`):

| If a response is not as expected, the card reader | GET RESPONSE commands in the message | MTB of up to 256 bytes | MTB of 257 to 512 bytes |
| --- | --- | --- | --- |
| stops, and returns the response | 0 (the default) | **1** | 2 |
| | 1 | 2 | **1** |
| stops, but does not return the response | 0 | **1** | 5: read again |
| | 1 | 2 | **1** |
| goes on | 0 | **1** | 5: read again, and two signatures |
| | 1 | **1** | **1** |

- With a card reader which **stops**, have the GET RESPONSE commands which nearly all of the cards need.
- With a card reader which **goes on**, have one GET RESPONSE, also if nearly all of the cards have an MTB of up to 256 bytes. It costs those a command, which took the three cards 5 to 7 ms, and no message, and a card with an MTB of up to 512 bytes is not read again, which takes longer than to read it one command at a time (see [below](#verified-on-a-real-card)).

As for the other cards:

- **A card which does not do as planned is read too**, and gets the same exchanges, or the same exception, as when it is read one command at a time. It may take more messages than that, and sign twice (see [when the plan does not hold](#when-the-plan-does-not-hold)).
- **Some foreign cards will have a bigger MTB** than those seen so far. MTS7 has RSA keys too, and an RSA key or signature is 256 bytes, where one for EC is 64: an emulated card has an MTB of 424 to 483 bytes if either the card or its issuer has an RSA key, and of 676 if both do. By default, that is two messages and three, with a card reader which stops and returns the response, and one signature.
- **Pass in the select application response.** If SELECT is in the message, what comes after it is planned for a response which has the application-related data, as those seen so far.

### INTERNAL AUTHENTICATE first

This is **test code, and not part of the artifact**: `Mts7BulkInternalAuthenticateFirstApduExchangesFactory`, a subclass of `Mts7BulkApduExchangesFactory` in the test sources of `simple-bulk-reader`, is how it was tried, on the emulated cards and on three real ones. The base class has the methods which it overrides, which are package-private, and not part of the API.

`new Mts7BulkInternalAuthenticateFirstApduExchangesFactory(random, 1)` sends INTERNAL AUTHENTICATE before the MTB, right after SELECT and GET DATA `6E`, which it needs:

```
INTERNAL AUTHENTICATE 00 88 00 00 20 <challenge> 00    expected: 9000
GET NEXT DATA         00 CC 7F 21 00
GET RESPONSE          00 C0 00 00 00
```

What it is for: **one message for a card with an MTB of up to 512 bytes, on either side of 256, with every kind of card reader**, and one signature. Nothing comes after the MTB, so nothing can cut off what the card has left of it, and it does not matter what a card answers to a GET RESPONSE which it has nothing left for. An MTB in more responses than that takes one more message for each, and nothing is read again.

**The exchanges are not in that order.** The plan is replayed through `Mts7ApduExchangesFactory`, which asks for the commands in its own order, GET NEXT DATA, GET RESPONSE, and INTERNAL AUTHENTICATE last. Each response is kept until it asks for the command, so the exchanges are in that order, and are the same as when the card is read one command at a time. `Mts7ApduPayloadsFactory` has what it needs, and the order on the wire is a thing between the factory and the transport.

What it costs, and assumes.

- It **assumes that the card returns its MTB after it has signed**. The default does not: the card is asked to sign last, as when it is read one command at a time. The emulated cards return their MTB after signing, and so do all three of the real cards which it has been tried on (see [below](#verified-on-a-real-card)).
- It **assumes that the signature comes in one response**, as it does from every card seen so far (64 bytes). GET NEXT DATA is the next command after INTERNAL AUTHENTICATE, and cuts off the rest of a signature in parts. If the card answers the GET RESPONSE for the rest with an error, it is read again, but if it answers `9000` with nothing in it, the signature is too short, and a valid card fails the verification. The default reads such a card right, as nothing comes after INTERNAL AUTHENTICATE.
- The card is asked to sign **before it is known that it returns its MTB**, so a card which does not (GET NEXT DATA rejected, such as with `6A88`) has its signature counter used for nothing. By default, a card reader which checks the status stops at GET NEXT DATA, and the card is not asked to sign.
- If the assumption does not hold, or the read fails for another reason after the card has signed, the card is **read again from SELECT, one command to a message, with INTERNAL AUTHENTICATE last**, as when [the plan does not hold](#when-the-plan-does-not-hold): a card which does not return its MTB after signing is read, and takes three messages more (and one more signature). If that read fails too, its exception is the one which is thrown, as when the card is read one command at a time, with the first as suppressed. A transport error is not read again.

`Mts7BulkInternalAuthenticateFirstApduExchangesFactoryTest` has these, with the emulated cards. A card which does not return its MTB after signing is a wrapper which answers `6A88` to GET NEXT DATA after INTERNAL AUTHENTICATE.

### What else was weighed

Messages after SELECT, with a card reader which stops and returns the response, for a card whose MTB is up to 256 bytes (Fidesmo, Norway prototype 1), and for one whose MTB is over 256 (Samtrafiken):

| Strategy | Up to 256 | Over 256 | |
| --- | --- | --- | --- |
| One command per message, as `Mts7ApduExchangesFactory` over such a transport | 2 | 3 | |
| **No GET RESPONSE in the message (the default)** | **1** | **2** | each card is sent what it is sent when it is read one command at a time |
| One GET RESPONSE: `new Mts7BulkApduExchangesFactory(random, 1)` | 2 | 1 | for cards with an MTB over 256 bytes, or a card reader which goes on (1 and 1) |
| The card reader knows what a GET RESPONSE is for: it leaves it out after `9000`, and sends it after `61xx` | 1 | 1 | nothing is sent which is not needed, but it is a rule which each card reader would have to be made for. They take a list of commands, and check a status at most |
| A list of the status words which let the message go on, for each command | 1 | 1 | the list for GET RESPONSE needs what each kind of card answers when it has nothing left (`6883`, `6D00`, `6F00`, ...), which cannot be told from an error when there was more |
| INTERNAL AUTHENTICATE before the MTB | 1 | 1 | not done by the artifact, and tried in the test code ([INTERNAL AUTHENTICATE first](#internal-authenticate-first)): it assumes that the card returns its MTB after it has signed, and asks it to sign before it is known that it returns it |

## Verified on a real card

`BulkCardReadingIntegrationTest` (excluded from the build like the other integration tests: `mvn test -pl simple/simple-bulk-reader -am -Dtest=BulkCardReadingIntegrationTest -Dsurefire.failIfNoSpecifiedTests=false -Dmts7.bulk.messageDelay=100`) reads the card on a reader in bulk, and then one command at a time, and compares them. It has system properties for the number of GET RESPONSE commands, and for what the card reader does.

These are the messages after SELECT, and the time, with each message taking 100 ms, in one run each, on 2026-12-22 (Norway prototype 1) and 2026-12-23. The signature is valid each time (`isVerifiedPrivateKeyPresent()`), and the commands of the exchanges are those of the read one command at a time:

| Message | If a response is not as expected, the card reader | Norway prototype 1 (MTB of 242 bytes) | Fidesmo (232 bytes) | Samtrafiken (258 bytes) |
| --- | --- | --- | --- | --- |
| One command at a time | | 2 messages, 290 ms | 2 messages, 273 ms | 3 messages, 414 ms |
| GET NEXT DATA (`9000`), INTERNAL AUTHENTICATE | stops, and returns the response | **1 message, 193 ms** | **1 message, 175 ms** | 2 messages, 319 ms |
| | stops, but does not return the response | | | 5 messages, 664 ms |
| | goes on | | | 5 messages, 738 ms, and two signatures |
| GET NEXT DATA, GET RESPONSE (`9000`), INTERNAL AUTHENTICATE | stops, and returns the response | 2 messages, 300 ms | 2 messages, 283 ms | **1 message, 219 ms** |
| | goes on | **1 message, 200 ms** | **1 message, 183 ms** | **1 message, 217 ms** |
| INTERNAL AUTHENTICATE (`9000`), GET NEXT DATA, GET RESPONSE (test code) | goes on | **1 message, 199 ms** | **1 message, 184 ms** | **1 message, 219 ms** |

- The card reader stopped at the `6102` of the Samtrafiken card to GET NEXT DATA, and at the `6883` of the Norway prototype 1 card and the `6D00` of the Fidesmo card to GET RESPONSE. Those two answer all of the default message as expected, so they were not tried with the other kinds of card reader, which do the same then.
- **The Samtrafiken card was read again from SELECT** when the card reader did not return the response to GET NEXT DATA, and when the card had been asked to sign with 2 bytes of its MTB left. It did sign then, so that took two signatures. Both took longer than one command at a time, so the message should be right for the card reader too, and not only for the cards.
- **The Fidesmo card rejects an extended Le** (`6700`), so it was also read as if it had said that it returns longer responses, with a throwaway test. By default, the card reader stopped at GET NEXT DATA, and the next message had it with a short Le: 2 messages and 281 ms, against 3 messages and 378 ms one command at a time, and one signature. With one GET RESPONSE, and a card reader which goes on, it was read again: 5 messages, 656 ms, and two signatures.

These are the answers of the three, to GET RESPONSE also when it was not needed:

| Command | Norway prototype 1 (participant 71) | Samtrafiken (participant 10) | Fidesmo (participant 36) |
| --- | --- | --- | --- |
| GET NEXT DATA `00 CC 7F 21 00` | `9000`, 242 bytes | `6102`, 256 bytes | `9000`, 232 bytes |
| GET RESPONSE `00 C0 00 00 00` | `6883`, nothing left | `9000`, 2 bytes | `6D00`, nothing left |
| INTERNAL AUTHENTICATE | `9000`, 64 bytes | `9000`, 64 bytes | `9000`, 64 bytes |

- **They sign after a GET RESPONSE which they had nothing left for**, which is what a card reader which goes on relies on. The Samtrafiken card was tried with that too, with more GET RESPONSE commands, and answered `6F00`. Each took the cards 5 to 7 ms.
- **They return the MTB after they have signed**, with the same answers, which is what [INTERNAL AUTHENTICATE first](#internal-authenticate-first) relies on. The Samtrafiken card also returned the rest of its MTB to a GET RESPONSE after the signature. A card which does not return its MTB after signing has not been seen.

This is not a benchmark: the delay is simulated, and the reader is on the same machine. What is left of the time is the card, and most of that the signature. No card of another kind than these three has been read in bulk, nor a card of Samtrafiken with an MTB of up to 256 bytes.

The Samtrafiken card often fails to power up the first time it is connected with (`pcscd` logs "Card absent or mute", and `connect()` fails with `SCARD_E_PROTO_MISMATCH`), so `ExternalReaderCardFactory` tries the connection again, once a second, until its timeout.

## How the exchanges are the same as when reading one command at a time

The plan is only a guess at what the sequential factory will ask for. The factory itself reads the card: `Mts7BulkApduExchangesFactory` (and `Mts7BulkInternalAuthenticateFirstApduExchangesFactory` in the test code, which extends it) hands it the responses to the planned commands, one at a time, as it asks for the commands (`Pipeline` in the source). So the exchanges, and the exceptions, and who is blamed for what, are those of `Mts7ApduExchangesFactory`, and there is no second copy of those rules. One thing is up to the plan: the MTB is asked for with a short Le if the response which says whether extended length is useful is in the same message, and the exchanges are then those of a reader which does not support extended length. A command which it does not ask for, such as a GET RESPONSE which the card had nothing left for, is left out. `Mts7BulkApduExchangesFactoryTest` reads each of the three cards both ways, with each kind of card reader, and compares the exchanges command by command and response by response, and verifies the card from them.

## When the plan does not hold

Each of these is a test in `Mts7BulkApduExchangesFactoryTest`, with a card of the emulator. The messages are those of a card reader which stops and returns the response, unless it says otherwise. To be read again is from SELECT, one command to a message.

| What happened | What is done | Messages |
| --- | --- | --- |
| The card says that there is more of its MTB (`61xx`) | The card reader stops, so INTERNAL AUTHENTICATE does not cut off the rest. The next message has the GET RESPONSE which the factory asks for, and INTERNAL AUTHENTICATE after it | 2, and one for each response after the second |
| `6Cxx`: the card asks for another Le | The next message has the command with the Le which the factory sends it with (`00 CC 7F 21 F2`), and what was planned after it | 2 |
| `6700` to an extended Le, from a card which says that it returns long responses | The next message has the command with a short Le, and what was planned after it | 2 |
| `6700` to a short Le | There is no other length. The card is blamed, as it is when it is read one command at a time, and it was not asked to sign | 1 |
| GET NEXT DATA is rejected, such as with `6A88` | INTERNAL AUTHENTICATE is not sent, and the read fails with the exception which the sequential read throws | 1 |
| The card says that there is more (`61xx`), and then does not return it, but answers the GET RESPONSE with an error | As above: the card is not asked to sign | 2 |
| The select application response is not passed in | SELECT goes first in the message, and the rest is planned for a response as those seen so far, which has the application-related data | 1 |
| The select application response has no application-related data | GET DATA `6E` goes first in the message | 1 |
| The select application response which is passed in is in parts (`61xx`) | GET RESPONSE goes first in the message | 1, and one for each part after the second |
| SELECT or GET DATA `6E` goes first in the message, and is answered in parts | The next message has the GET RESPONSE which the factory asks for, and all of what was planned after it | 2, and one for each part after the second |
| The card says that extended length is useful in a response which is in the message, to a reader which supports it | The card has been asked for its MTB with a short Le by then, and the read goes on with that, which every card supports. A card which fails with it all the same is read again, with an extended Le | as for a card which does not say so |
| SELECT goes first in the message, and its response has no application-related data | The factory asks for GET DATA `6E`, which was not sent, and by then INTERNAL AUTHENTICATE is, so the card is read again. **Not solved**: it would take a command more for every card. Passing in the select application response avoids it. No card seen so far does this | 1 and one for each command, and two signatures |
| The card reader goes on, and the card is sent a command too early, such as INTERNAL AUTHENTICATE when there is more of its MTB | It is not known which state the card is in, so it is read again | 1 and one for each command, and two signatures |
| The card reader does not return a response which is needed | The card is read again | 1 and one for each command |

And if there are GET RESPONSE commands in the message:

| What happened | What is done | Messages |
| --- | --- | --- |
| The card had nothing left for the GET RESPONSE | The card reader stops there, whatever the card answers. INTERNAL AUTHENTICATE goes in the next message | 2, or 1 with a card reader which goes on |
| `6Cxx` or `6700` to GET NEXT DATA | The card has been sent the GET RESPONSE, as nothing is expected of the command before it, and it is not known which state it is in. The card is read again | 1 and one for each command |
| The card does not sign after a GET RESPONSE with nothing left | The read fails, and the card is blamed, although it is read one command at a time. **Not solved**: it answers as a card which does not sign at all. By default there is no such GET RESPONSE. No card seen so far does this | the read fails |

## What this does not do

- It does not speak MQTT: `Mts7BulkExchange` is the contract, and an implementation is a message to the card reader, and the answer to it.
- `ProcessorMts7ApduExchangesFactory` in `reader`, which sends the same commands as `Mts7ApduExchangesFactory` and processes the responses as they come, has no bulk counterpart.
