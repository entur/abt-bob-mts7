[![Maven Central](https://img.shields.io/maven-central/v/no.entur.abt.bob.mts7/mts7-parent.svg)](https://mvnrepository.com/artifact/no.entur.abt.bob.mts7/mts7-parent)

# abt-bob-mts7
This project hosts a set of modules for [MTS7](https://samtrafiken.atlassian.net/wiki/spaces/BOB/pages/5192286235/MTS+7+Travel+Card+Application) NFC tag reader support. Supports two kinds of client:

 * Thin client
   * issues commands and collects resulting response APDUs
   * relies on the backend to do the heavy lifting (i.e. parsing etc)
 * Regular client
   * issues commands and collects resulting response APDUs
   * attempts to make the server do the heavy lifting
   * falls back to parsing locally
     * verify the card has private key
     * verify keychain

# License
[European Union Public Licence v1.2](https://eupl.eu/), see [LICENSE.txt](LICENSE.txt).

Two files in the `api` module are from OpenJDK, and keep its licence, the GNU General Public License version 2 with the "Classpath" exception, see [LICENSE-GPL2-CLASSPATH.txt](LICENSE-GPL2-CLASSPATH.txt): [CommandAPDU.java](api/src/main/java/no/entur/abt/bob/mts7/api/apdu/CommandAPDU.java) and [ResponseAPDU.java](api/src/main/java/no/entur/abt/bob/mts7/api/apdu/ResponseAPDU.java).

## Implementation guide

> **The guides are for clients only**, i.e. the code which talks to the card (for example a mobile app or a terminal). They do not cover the server which receives the commands and responses. Parsing and verifying those on a server is done with `core`.

Select between three approaches: the first is the thin client, and the other two are the regular client.

 * [online only](#online-only)
 * [online with offline fallback](#online-with-offline-fallback)
 * [offline](#offline)

### Before you start

 * Add the artifact which you need (group id `no.entur.abt.bob.mts7`, use the latest release):
   * `simple-reader` for online only. It only depends on `api` and `simple-api`, so there is no parsing or crypto in the client.
   * `simple-bulk-reader` for online only, over a transport where each message takes a while (see [reading a card in bulk](docs/BULK_READ.md)). It depends on `simple-reader`, `simple-api` and `api`, so there is no parsing or crypto in the client either.
   * `reader` for online with offline fallback and for offline. It brings `core` and `simple-reader`.
   * For tests, `emulator` has an emulated card, which can be made to be forged, cloned, or to sabotage the reading, and AssertJ assertions on it, on a verified card, and on a card read on the backend and on the device. See the [example](examples/mts7-reader-example/README.md), which reads it both ways.
 * On Android, the artifacts need Android 8 (API level 26) or later, and no core library desugaring. The build checks this with Animal Sniffer for `api`, `mtb`, `simple-api`, `simple-reader`, `simple-bulk-reader`, `core` and `reader`.
 * Implement your own class of type `Mts7Exchange` for talking to the card (`transceive(byte[])`), and say whether your reader supports extended length (`isExtendedLengthSupported()`, false by default). The library sends the commands and checks the status codes of the responses (see [the commands which the reader sends](docs/READER_COMMANDS.md)).
 * Over a transport where each message takes a while, such as MQTT to a card reader: add `simple-bulk-reader`, implement `Mts7BulkExchange`, which sends several commands in one message, some of them with an expected status for the card reader to check, and read with `createCardInBulk(..)` of `Mts7BulkApduExchangesFactory`. It gets the same exchanges as `Mts7ApduExchangesFactory`, but for the order, in one message for a card which does as expected, instead of one for each command (see [reading a card in bulk](docs/BULK_READ.md)).
 * Create the factories **once** and share them between card readers and threads, see [Threads and performance](#threads-and-performance).

<details>
  <summary>Dependencies (Maven and Gradle)</summary>

```xml
<dependency>
    <groupId>no.entur.abt.bob.mts7</groupId>
    <artifactId>reader</artifactId>
    <version>VERSION</version>
</dependency>
```

```groovy
implementation "no.entur.abt.bob.mts7:reader:VERSION"
```
</details>

<details>
  <summary>Mts7Exchange for Android (IsoDep)</summary>

`IsoDep.transceive` will do, with whether the phone supports extended length. Use it while the card is connected:

```java
IsoDep isoDep = IsoDep.get(tag);
isoDep.connect();
try {
    Mts7Exchange exchange = Mts7Exchange.withExtendedLength(isoDep::transceive, isoDep.isExtendedLengthApduSupported());

    // ... read the card using the exchange, see below
} finally {
    isoDep.close();
}
```

The library sends the MTB command with an extended Le only if both the phone and the card support extended length, and otherwise gets the MTB in parts of up to 256 bytes (see [extended length](docs/READER_COMMANDS.md#extended-length)). `isoDep::transceive` on its own says that the phone does not.

For a PC reader using `javax.smartcardio`, see the [example](examples/mts7-reader-example).
</details>

### Online only
Overview:
 
 * issue three (logical) commands and store command/responses as raw APDUs
   * the response to any command may be split due to max transceive length (so checking the response status code is necessary: `61xx` means that there is more data, which is fetched with GET RESPONSE, MTS7 2.1)
 * post to backend as a command/response train
   * split commands can be submitted together or in (original) parts; the library keeps the original parts

In other words, no parsing or crypto operations are necessary in client.

Implementation using 'thin' client:

 * add `simple-reader` artifact
 * Implement your own class of type `Mts7Exchange` for talking to the card
 * Create an instance of `Mts7ApduExchangesFactory`
 * Create `Mts7ApduExchanges` from `Mts7ApduExchangesFactory.createCard(..)`. Pass the response to *select application* if your platform has already selected the application, or null to have the library do it.
 * Post the exchanges (`getExchanges()`) to the backend.

`createCard(..)` throws `IOException` if the card cannot be reached (for example if it is moved away from the reader) and an `InvalidCardMts7Exception` if the card answers something unexpected (`UnableToSelectApplicationException` if the application cannot be selected, `UnexpectedCardResponseException` for other status words). A card which rejects every length which a command can be sent with (`6700`) is to blame too. It throws a `ReaderMts7Exception` if the card could not be read through no fault of its own: `MalformedCardResponseException` if your `Mts7Exchange` returns no response.

<details>
  <summary>Code example (backend stands for your own code)</summary>

```java
// once: shared by all card readers and threads
Mts7ApduExchangesFactory factory = new Mts7ApduExchangesFactory();

// for each card, where 'exchange' is the Mts7Exchange for the card
// (null: the library selects the application; pass the response if your platform has already done so)
Mts7ApduExchanges exchanges = factory.createCard(exchange, null);

// the command and response of each exchange, in order: select application, get next data
// (followed by get response for as long as the card has more data), internal authenticate
backend.post(exchanges.getExchanges());
```
</details>

### Online with offline fallback

Overview:
 
 * (optional) retrieve the participant metadata, which has the public keys of the issuers, from the backend. It is needed to verify the trust chain locally.
 * issue three (logical) commands and store command/responses as raw APDUs
   * some commands are split due to max transceive length
   * the card is also processed in the background while it is read, so the result is (almost) ready when the card has been read
 * post to backend as a command/response train
   * split commands can be submitted together or in (original) parts
 * if server call fails, use the card details which were worked out locally (decoded, and the card verified)
   * without talking to the card again 

Implementation:

 * add `reader` artifact
 * Implement your own class of type `Mts7Exchange` for talking to the card
 * Create a `Mts7ProcessorFactory`, which needs an `Executor` for its processors (yours: the library creates no threads, and you shut it down when the application stops):
   * Most secure: `VerifyTrustChainMts7ProcessorFactory` (requires the public keys of the issuers via `ParticipantPublicKeys`, which you build from the participant metadata, see [signed participant metadata](#signed-participant-metadata); built with `newBuilder().withTrustUnknownRootKeys(true)`, a card whose issuer key is not among them is only checked for the private key, see [TRUST_CHAIN.md](docs/TRUST_CHAIN.md)) or
   * Less secure: `VerifyKeyPairMts7ProcessorFactory` (only checks that the card has the private key, not who issued it)
   * Both require a `RevokedCards`, which says whether a card is revoked. Where that information comes from is up to you; `RevokedCards.notChecked()` accepts revoked cards. See [Revoked cards](docs/TRUST_CHAIN.md#revoked-cards)
 * Create `InFlightMts7CardFactory` 
 * Create `InFlightMts7Card` from `InFlightMts7CardFactory.create(..)` which contains the `Mts7ApduExchanges`. It is `Closeable`: close it when done (try-with-resources), or the processor keeps waiting for the card (for at most a minute).
 * Post the exchanges to the backend. If this fails, then
 * Call on `InFlightMts7Card.getMts7Card(timeout)` (in milliseconds; zero waits until the processing has finished) to obtain a `Mts7Card`
 * Process card details (thumbprint, serial etc) locally. Identify the card by its thumbprint: the serial is not signed by the issuer, see [what identifies a verified card](docs/TRUST_CHAIN.md#what-identifies-a-verified-card)

`getMts7Card(..)` tells whose problem it is when a card is not verified: the card's, the reader's or the verifier's (see [Who is to blame](docs/WHO_IS_TO_BLAME.md) for every problem).

 * `InvalidCardMts7Exception` if the card cannot be trusted (a problem on the card side). For the details of such a card, use `LenientMts7CardFactory` (see below).
   * `TrustChainInvalidCardMts7Exception` (trust chain only) if the card certificate was not signed by a known issuer: the issuer signature is not valid or malformed, its algorithm (`alg` in the header) does not match the issuer key, the issuer key is for tickets only (`bob_sc`), or the issuer key is not among the public keys (unless the factory was built with `withTrustUnknownRootKeys(true)`).
     * `UnknownIssuerKeyInvalidCardMts7Exception` (a subclass) if the issuer key is not among the public keys, with `getIssuerId()` and `getKeyId()`, and the `UnknownIssuerKeyPolicy` blames the card (see [Unknown issuer keys](docs/WHO_IS_TO_BLAME.md#unknown-issuer-keys)).
   * `KeyPairInvalidCardMts7Exception` if the card did not prove that it has the private key, as for a cloned card, or its signature is malformed.
   * `NonCompliantIccKeyInvalidCardMts7Exception` if the public key of the card (`tpk` in its certificate) is not as MTS7 specifies it: missing, of a type which is not in MTS7 (EC with P-256, or RSA with a modulus of 2048 bits), or malformed.
   * `ValidityPeriodInvalidCardMts7Exception` if the certificate of the card has expired, or is not valid yet, by the clock of the machine which verifies it.
   * `InvalidCardMts7Exception` itself if what the card returned is malformed: an issuer signature algorithm `alg` which is missing or not `ES256` or `RS256` (checked by all factories and processors before the issuer key is looked up), or application-related data (6E) without a valid application identifier, which has the serial and the participant identifier, or with a participant identifier which is not the issuer (`iid`) of the card certificate.
 * `ReaderMts7Exception` if the card was not completely read, as the processor was closed or the card was not read in time (`MissingCardCommandsException`), or the input was not as a reader following MTS7 provides it: no application-related data, neither in the select application response nor from GET DATA (`InsufficientCardCommandsException`), or a challenge for internal authenticate which is not a SHA-256 hash of 32 bytes (`MalformedCardCommandException`).
 * `TimeoutException` if the processing did not finish within the timeout. Nobody is to blame; the processing goes on, so it can be waited for again. After `close()`, a processing which has begun is still waited for: it stops waiting for more input, but goes on with the input which has arrived. If the executor has not begun it yet, `waitForVerify(0)` runs it on the calling thread, while a wait with a timeout only waits.
 * `ExecutionException` if the processing failed because of a problem with the verifier, which is the cause: a `VerifierMts7Exception`, namely
   * `UnableToConstructIssuerKeyException` if the issuer key of the card is among the public keys but cannot be created, is of a type which is not supported, or is not accepted by the security provider,
   * `UnableToConstructIccKeyException` if the public key of the card is as MTS7 specifies it, but not accepted by the security provider,
   * `NoSuchAlgorithmMts7Exception` if the security provider does not have a key or signature algorithm (the cause is the `NoSuchAlgorithmException`),
   * `UnableToConstructThumbprintKeyException` if the thumbprint of the card's public key cannot be created although the key can, or
   * `OutdatedIssuerKeysException` if the issuer key is not among the public keys, and the `UnknownIssuerKeyPolicy` blames the keys, which may be out of date;

   or a `RejectedExecutionException` if the executor did not run the processor. Anything else, such as a `RuntimeException` or an `Error`, is a bug.

<details>
  <summary>Code example (backend, participantMetadataJson, revoked and useLocally are your own code)</summary>

```java
// once, when the application starts: the public keys of the issuers, from the backend
// (parsed only; if it is not from your own backend, verify it first, see signed participant metadata)
List<ParticipantMetadata> participants = new ParticipantMetadataJwsParser().parseParticipantMetadata(participantMetadataJson.getBytes(StandardCharsets.UTF_8));
ParticipantPublicKeys keys = ParticipantPublicKeys.newBuilder().withParticipants(participants).build();

// your revocation information, which is asked while the card is on the reader; RevokedCards.notChecked() if there is none
RevokedCards revokedCards = thumbprint -> revoked.contains(Base64.getUrlEncoder().withoutPadding().encodeToString(thumbprint));

ExecutorService executor = Executors.newCachedThreadPool(); // yours: shut it down when the application stops
Mts7ProcessorFactory processorFactory = new VerifyTrustChainMts7ProcessorFactory(keys, executor, revokedCards);
InFlightMts7CardFactory factory = new InFlightMts7CardFactory(processorFactory);

// for each card, where 'exchange' is the Mts7Exchange for the card:
// reading the card also feeds the processor, which works on the card details in the background
try (InFlightMts7Card inFlight = factory.create(exchange, null)) {
    Mts7ApduExchanges exchanges = inFlight.getMts7ApduExchanges();
    try {
        backend.post(exchanges.getExchanges());
    } catch (IOException e) {
        // the server could not be reached: use what was worked out while the card was read
        try {
            Mts7Card card = inFlight.getMts7Card(1000); // wait for at most a second

            useLocally(card);
        } catch (InvalidCardMts7Exception e2) {
            // a problem on the card side: reject the card
        } catch (ReaderMts7Exception e2) {
            // the card was not completely read: try again
        } catch (TimeoutException e2) {
            // not processed in time: try again, or wait longer
        } catch (ExecutionException e2) {
            // a problem with the verifier, see e2.getCause()
        }
    }
}
```
</details>

### Signed participant metadata

The participant metadata is published as a JWS (general JSON serialization), signed by the publisher of the metadata. Verify it before you use its keys, as whoever controls the participant metadata decides which cards are trusted:

 * `VerifiedParticipantMetadataFactory` parses the JWS, verifies its signatures and only then parses the payload (`ParticipantMetadataJwsParser` and `ParticipantMetadataJwsVerifier` do the parts).
 * The trusted keys are a JWK set which you have got from the publisher in advance; a signature is matched to a key by `kid`. One valid signature by a trusted key is enough, so a primary and a fallback signature can be combined; `getVerifiedHeaders()` tells which ones were verified.
 * The validity period of a signature (`notvalidbefore` and `notvalidafter` in its header) is checked against the current time, or a time of your own. Each of the two checks can be turned off in the constructor of the verifier, and a signature which does not have them is not limited in time.
 * What the library does not know does not stop the rest of the metadata, which is of all the participants: an unknown property or value (such as a new type of endpoint) is ignored, but a key with an unknown value (such as a new signature constraint `bob_sc`) cannot be used. A plain `ObjectMapper` instead rejects all of it.
 * `UnableToVerifyParticipantMetadataException` is thrown if the JWS or its payload cannot be parsed, or if no signature could be verified.

<details>
  <summary>Code example (trustedKeysJson and participantMetadataJws are your own)</summary>

```java
// the keys of the publisher of the participant metadata, which you trust
JWKSet trustedKeys = JWKSet.parse(trustedKeysJson);

VerifiedParticipantMetadataFactory metadataFactory = new VerifiedParticipantMetadataFactory(new ParticipantMetadataJwsParser(),
        new ParticipantMetadataJwsVerifier(trustedKeys));

// throws UnableToVerifyParticipantMetadataException if the participant metadata cannot be trusted
VerifiedParticipantMetadata verified = metadataFactory.create(participantMetadataJws);

ParticipantPublicKeys keys = ParticipantPublicKeys.newBuilder().withParticipants(verified.getParticipantMetadata()).build();
```
</details>

If the metadata is updated while the application runs, use `UpdatableVerifyMts7CardFactorySupplier`: call `update(verified, loadedFromSourceAt)` with each download, and get the factory from it for each card. It must be built with a `RevokedCards`, as the other verifiers (see [Revoked cards](docs/TRUST_CHAIN.md#revoked-cards)).

 * It refuses metadata with a lower serial than that in use, which may have keys which are withdrawn since.
 * If the updates stop, for example because a device is offline, the last issuer keys are still used, also after the metadata is no longer valid (`notvalidafter`). A key which is withdrawn in the meantime is then still trusted.
 * To stop instead, build it with `withStopWhenExpired(true)`. After that time, no card is verified until there is new metadata, which is reported as a problem with the verifier (`OutdatedIssuerKeysException`).
 * An application which does not stop must also be able to load its stored metadata after that time, if it is restarted: verify the stored copy, but not a download, with `new ParticipantMetadataJwsVerifier(trustedKeys, true, false)`.

To store the participant metadata, keep the JWS and verify it again when it is loaded, as the serial and the validity period are in its signatures. If you do not need them, you can keep the payload of a verified JWS (`getJws().getPayload().toBytes()`) and parse it with `ParticipantMetadataJwsParser.parseParticipantMetadata(byte[])`, which does not verify anything.

### Offline

 * Like above, just don't post anything to the server.
 * Or read the card first and process it afterwards: `Mts7ApduPayloadsFactory` sorts out the responses of the exchanges, and `VerifyMts7CardFactory` verifies the card (`VerifyKeyPairMts7CardFactory` if there are no public keys; built with `newBuilder().withTrustUnknownRootKeys(true)`, a card whose issuer key is not among the public keys is verified like that, see [TRUST_CHAIN.md](docs/TRUST_CHAIN.md)). For the details of a card which cannot be verified, `LenientMts7CardFactory` extracts as much as it can from the payloads which there are, instead of rejecting the card; nothing which it returns can be trusted. `Mts7ApduPayloadsFactory` rejects exchanges which are not complete, so for a partial read the payloads are set on a `Mts7ApduPayloads` by the caller (the tests of `core` have a `LenientMts7ApduPayloadsFactory` which does that).

<details>
  <summary>Code example</summary>

```java
// once: shared by all card readers and threads ('keys' are the ParticipantPublicKeys, and 'revokedCards' the RevokedCards, see above)
Mts7ApduExchangesFactory exchangesFactory = new Mts7ApduExchangesFactory();
Mts7ApduPayloadsFactory payloadsFactory = new Mts7ApduPayloadsFactory();
VerifyMts7CardFactory cardFactory = new VerifyMts7CardFactory(keys, revokedCards);

// for each card, where 'exchange' is the Mts7Exchange for the card
Mts7ApduExchanges exchanges = exchangesFactory.createCard(exchange, null);

try {
    Mts7ApduPayloads payloads = payloadsFactory.createCard(exchanges);
    Mts7Card card = cardFactory.create(payloads);
} catch (UnknownIssuerKeyInvalidCardMts7Exception e) {
    // the card refers to an issuer key which is not among the keys: a forged card, or the participant metadata is out of date;
    // log e.getIssuerId() and e.getKeyId() separately
} catch (InvalidCardMts7Exception e) {
    // a problem on the card side: it does not have the private key, was not issued by one of the issuers of the keys, or returned something malformed
} catch (ReaderMts7Exception e) {
    // a problem with the reader: the exchanges are not as a reader following MTS7 sends them
} catch (VerifierMts7Exception e) {
    // a problem with the verifier: an issuer key which cannot be created, a security provider without a signature algorithm, or a thumbprint which cannot be created
}
```
</details>

The card factories (`create(..)`) and the processors tell the sides apart in the same way, see [Who is to blame](docs/WHO_IS_TO_BLAME.md). The factories throw a problem with the verifier as it is, on the calling thread. Their constructors still throw `NoSuchAlgorithmException`, as the digest algorithm is checked when they are created. A verified card always has a thumbprint.

## Who is to blame

Every problem is the problem of one side: the card (`InvalidCardMts7Exception`), the reader which read the card and sent the exchanges (`ReaderMts7Exception`), or the verifier, which checks the card (`VerifierMts7Exception`). See [Who is to blame](docs/WHO_IS_TO_BLAME.md) for every problem, also command by command, and for [unknown issuer keys](docs/WHO_IS_TO_BLAME.md#unknown-issuer-keys).

## Trust chain

A card is verified with a chain of two certificates, the public key of the issuer (from the participant metadata) and the card certificate on the chip, followed by a signature made by the card. See [Trust chain](docs/TRUST_CHAIN.md) for an illustration and for what each factory checks.

The reader makes a new random challenge for each read, and a verifier which gets the exchanges from a reader relies on that: see [The challenge is up to the reader](docs/TRUST_CHAIN.md#the-challenge-is-up-to-the-reader) before accepting exchanges from a reader which is not trusted.

## Threads and performance

The factories are thread safe and are meant to be created **once** and shared by all threads and card readers. The first card is much slower than the next ones, unless the application warms up first. See [Performance](docs/PERFORMANCE.md) for how to warm up, with measurements from a phone.

## Testing
An `emulator` artifact has an emulated card for tests, see [above](#before-you-start). A `test` artifact for analyzing and/or testing real cards is included with the project.

<details>
  <summary>Example output 1 (TLV)</summary>

```
[main] INFO no.entur.abt.bob.mts7.test.record.TlvCborPrinterCard - -> Select application null: 00A4040006A00000078101
[main] INFO no.entur.abt.bob.mts7.test.record.TlvCborPrinterCard - <- Command correct. :64296E274F10A0000007810101000A0000175F96B61D7A0593030000248A01007F660802020105020201029000 (in 22ms) 
64 29 
      6E 27 -- Application related data 
            4F 10 -- Application Identifier (ADF Name) 
                  A0 00 00 07 81 01 01 00 0A 00 00 17 5F 96 B6 1D 
            7A 05 -- Security-support data 
                  93 03 -- Digital signature counter 
                        00 00 24 
            8A 01 -- Life-cycle status byte 
                  00 
            7F 66 08 -- Extended Length Information 
                     02 02 -- Maximum APDU length
                           01 05 
                     02 02 -- Maximum APDU length
                           01 02
```
</details>

<details>
  <summary>Example output 2 (CBOR)</summary>

```
[main] INFO no.entur.abt.bob.mts7.test.record.TlvCborPrinterCard - -> Get next data: 00CC7F21000000
[main] INFO no.entur.abt.bob.mts7.test.record.TlvCborPrinterCard - <- A26176426131617058F88358B1A663616C6765455332353663696964623130636B69646B31303A3230323330323133636D69766136636E6266703230323330363136543131303233365A6374706BA4636B74796245436363727665502D3235366178782B67524531454B772D63475F37415543306835372D54355759416E51634457597275374A776D4C476756666F6179782B706B516B6A56636832543264615F582D4B5368735141515A306A47485A483179775A47546456646236645141A05840A5D45B265A806B649F19432F05F91FAB5854AEAFCFC1B75A63072B88F2EB35BA5A7A3B53B5FC71A3C3DCC7727E9C8C9845F7DEF2756179D54D111E46E58C46039000 (in 37ms)
{
  "v" : "1",
  "p" : [ {
    "alg" : "ES256",
    "iid" : "10",
    "kid" : "10:20230213",
    "miv" : "6",
    "nbf" : "20230616T110236Z",
    "tpk" : {
      "kty" : "EC",
      "crv" : "P-256",
      "x" : "gRE1EKw-cG_7AUC0h57-T5WYAnQcDWYru7JwmLGgVfo",
      "y" : "pkQkjVch2T2da_X-KShsQAQZ0jGHZH1ywZGTdVdb6dQ"
    }
  }, { }, "A5D45B265A806B649F19432F05F91FAB5854AEAFCFC1B75A63072B88F2EB35BA5A7A3B53B5FC71A3C3DCC7727E9C8C9845F7DEF2756179D54D111E46E58C4603" ]
}
```
</details>

## Links:

 - https://github.com/entur/abt-bob-openapi
 - https://bitbucket.org/samtrafiken/workspace/projects/BOBS
 - https://samtrafiken.atlassian.net/wiki/spaces/BOB/pages/110985249/How+does+it+work
 - https://samtrafiken.atlassian.net/wiki/spaces/BOB/pages/1375404281/MTS+Documentation
 - https://github.com/kirei/mts7-javacard
