package no.entur.abt.bob.mts7.example;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import javax.smartcardio.CardException;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;

import no.entur.abt.bob.api.pm.model.MtbJwkPublic;
import no.entur.abt.bob.api.pm.model.ParticipantMetadata;
import no.entur.abt.bob.mts7.core.DefaultVerifyMts7CardFactorySupplier;
import no.entur.abt.bob.mts7.core.LenientMts7CardFactory;
import no.entur.abt.bob.mts7.core.Mts7ApduPayloads;
import no.entur.abt.bob.mts7.core.Mts7ApduPayloadsFactory;
import no.entur.abt.bob.mts7.core.Mts7Card;
import no.entur.abt.bob.mts7.core.UnknownIssuerKeyPolicy;
import no.entur.abt.bob.mts7.core.UpdatableVerifyMts7CardFactorySupplier;
import no.entur.abt.bob.mts7.core.VerifyKeyPairMts7CardFactory;
import no.entur.abt.bob.mts7.core.VerifyMts7CardFactory;
import no.entur.abt.bob.mts7.core.exception.KeyPairInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.MissingCardCommandsException;
import no.entur.abt.bob.mts7.core.exception.OutdatedIssuerKeysException;
import no.entur.abt.bob.mts7.core.exception.TrustChainInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.UnableToConstructIssuerKeyException;
import no.entur.abt.bob.mts7.core.exception.UnknownIssuerKeyInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.pki.Mts1Algorithms;
import no.entur.abt.bob.mts7.core.pki.ParticipantPublicKeys;
import no.entur.abt.bob.mts7.core.pki.jws.ParticipantMetadataJwsParser;
import no.entur.abt.bob.mts7.core.pki.jws.ParticipantMetadataJwsVerifier;
import no.entur.abt.bob.mts7.core.pki.jws.VerifiedParticipantMetadata;
import no.entur.abt.bob.mts7.core.pki.jws.VerifiedParticipantMetadataFactory;
import no.entur.abt.bob.mts7.mtb.IssuerSignatureProtectedHeader;
import no.entur.abt.bob.mts7.mtb.MobileTicketBundleParser;
import no.entur.abt.bob.mts7.reader.InFlightMts7Card;
import no.entur.abt.bob.mts7.reader.InFlightMts7CardFactory;
import no.entur.abt.bob.mts7.reader.processor.Mts7Processor;
import no.entur.abt.bob.mts7.reader.processor.Mts7ProcessorFactory;
import no.entur.abt.bob.mts7.reader.processor.VerifyKeyPairMts7ProcessorFactory;
import no.entur.abt.bob.mts7.reader.processor.VerifyTrustChainMts7ProcessorFactory;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;
import no.entur.abt.bob.mts7.simple.reader.Mts7ApduExchangesFactory;
import no.entur.abt.bob.mts7.simple.reader.Mts7Exchange;
import no.entur.abt.bob.mts7.test.ExternalReaderCard;
import no.entur.abt.bob.mts7.test.ExternalReaderCardFactory;
import no.entur.abt.bob.mts7.test.record.bob.Mts7PrettyPrinterCard;
import no.entur.abt.bob.mts7.test.record.bob.Mts7TlvPrettyPrinter;
import no.entur.abt.bob.mts7.utils.nfc.Card;

/**
 * The full suite for a real MTS7 card in a card reader (PC/SC, with javax.smartcardio). It reads the card in every way the library offers, and verifies it with
 * and without root keys: the issuer public keys of the participant metadata, from the set signed by Samtrafiken (verified with its keys) or from the set as it
 * is.
 * <p>
 * It also has the negative cases which a genuine card allows, one side at a time. For the card: another root key (door 2), and the signature against another
 * challenge, as from a clone (door 3). For the verifier: no root keys at all, or a root key which cannot be used. For the reader: a card which was not completely
 * read. And for a root key which is not among the root keys which are loaded, the card or the keys, as the policy decides. A card which is itself not valid (forged, malformed, or one which tries to
 * get the reader blamed) needs test vectors, which the unit tests have.
 * <p>
 * Put the card on the reader and leave it there: every test reads it again. Each read has the card sign a challenge, which counts up its signature counter.
 * Without a reader with a card, the tests are skipped.
 * <p>
 * Not run by the build, as the name ends with <code>IntegrationTest</code>. Run it from the IDE, or with
 *
 * <pre>
 * mvn -pl examples/mts7-reader-example -am test -Dtest=CardReadingFullSuiteIntegrationTest -Dsurefire.failIfNoSpecifiedTests=false
 * </pre>
 * <p>
 * System properties:
 * <ul>
 * <li><code>mts7.card.timeout</code>: how long to wait for a card, in milliseconds (default 10000)</li>
 * <li><code>mts7.participantMetadataJws</code>: a file with the signed participant metadata (JWS) to use instead of the bundled one, for example a current set
 * downloaded by hand (see the README). Nothing is ever downloaded by the tests.</li>
 * <li><code>mts7.print</code>: <code>true</code> to print the commands and responses</li>
 * </ul>
 */

public class CardReadingFullSuiteIntegrationTest {

	private static final Logger LOGGER = LoggerFactory.getLogger(CardReadingFullSuiteIntegrationTest.class);

	private static final long TIMEOUT = Long.getLong("mts7.card.timeout", 10000);
	private static final boolean PRINT = Boolean.getBoolean("mts7.print");

	private static final int CONNECT_ATTEMPTS = 5;
	private static final long CONNECT_PAUSE = 200;

	private static final ExternalReaderCardFactory READER = new ExternalReaderCardFactory();

	// the root keys from the participant metadata signed by Samtrafiken, verified with its keys
	private static List<ParticipantMetadata> signedParticipants;
	private static ParticipantPublicKeys signedKeys;
	// from the participant metadata as it is, without a signature
	private static ParticipantPublicKeys unsignedKeys;
	// no root keys at all
	private static ParticipantPublicKeys noKeys;

	private static ExecutorService executor;

	@BeforeAll
	public static void setUp() throws Exception {
		// first, so that a participant metadata set which cannot be used fails also without a card
		signedParticipants = readSignedParticipantMetadata();
		signedKeys = ParticipantPublicKeys.newBuilder().withParticipants(signedParticipants).build();

		try (InputStream in = CardReadingFullSuiteIntegrationTest.class.getResourceAsStream("/participantMetadata.json")) {
			unsignedKeys = ParticipantPublicKeys.newBuilder()
					.withParticipants(Arrays.asList(new ObjectMapper().readValue(in, ParticipantMetadata[].class)))
					.build();
		}
		noKeys = ParticipantPublicKeys.newBuilder().withParticipants(Collections.emptyList()).build();

		try {
			READER.createCardReader(TIMEOUT);
		} catch (CardException | RuntimeException e) {
			Assumptions.abort("No card in a card reader: " + e.getMessage());
		}

		executor = Executors.newCachedThreadPool(runnable -> {
			Thread thread = new Thread(runnable, "mts7-processor");
			thread.setDaemon(true);
			return thread;
		});
	}

	@AfterAll
	public static void tearDown() {
		if (executor != null) {
			executor.shutdownNow();
		}
	}

	/**
	 * The participant metadata signed by Samtrafiken: the bundled set, or the one given with <code>mts7.participantMetadataJws</code>. The signatures are
	 * verified with the keys of Samtrafiken production. Its validity period is logged rather than checked, as the bundled set expires a week after it was
	 * signed.
	 */

	private static List<ParticipantMetadata> readSignedParticipantMetadata() throws Exception {
		String file = System.getProperty("mts7.participantMetadataJws");
		String jws = file != null ? new String(Files.readAllBytes(Paths.get(file)), StandardCharsets.UTF_8) : resource("/participantMetadataJws.json");

		VerifiedParticipantMetadataFactory factory = new VerifiedParticipantMetadataFactory(new ParticipantMetadataJwsParser(),
				new ParticipantMetadataJwsVerifier(JWKSet.parse(resource("/samtrafiken-prod.json")), true, false));
		VerifiedParticipantMetadata verified = factory.create(jws);

		for (JWSHeader header : verified.getVerifiedHeaders()) {
			LOGGER.info("Participant metadata ({}) signed by Samtrafiken with key {}, valid from {} until {}", file != null ? file : "bundled",
					header.getKeyID(), header.getCustomParam("notvalidbefore"), header.getCustomParam("notvalidafter"));
		}
		return verified.getParticipantMetadata();
	}

	private static String resource(String name) throws IOException {
		try (InputStream in = CardReadingFullSuiteIntegrationTest.class.getResourceAsStream(name)) {
			assertNotNull(in, name);

			ByteArrayOutputStream out = new ByteArrayOutputStream();
			byte[] buffer = new byte[64 * 1024];
			int count;
			while ((count = in.read(buffer)) != -1) {
				out.write(buffer, 0, count);
			}
			return new String(out.toByteArray(), StandardCharsets.UTF_8);
		}
	}

	// the backend: everything is read first, then verified

	@Test
	public void backendWithRootKeysFromSignedParticipantMetadata() throws Exception {
		Mts7ApduPayloads payloads = read(card -> readAll(card, null));
		assertIssuerKeyKnown(signedKeys, payloads);

		assertVerified("backend, signed root keys", new VerifyMts7CardFactory(signedKeys).create(payloads), true);
	}

	@Test
	public void backendWithRootKeysFromUnsignedParticipantMetadata() throws Exception {
		Mts7ApduPayloads payloads = read(card -> readAll(card, null));
		assertIssuerKeyKnown(unsignedKeys, payloads);

		assertVerified("backend, unsigned root keys", new VerifyMts7CardFactory(unsignedKeys).create(payloads), true);
	}

	@Test
	public void backendWithoutRootKeys() throws Exception {
		// only that the card has the private key for the public key in its certificate (door 3), not who issued it
		Mts7ApduPayloads payloads = read(card -> readAll(card, null));

		assertVerified("backend, key pair only", new VerifyKeyPairMts7CardFactory().create(payloads), false);
		assertVerified("backend, trusting unknown root keys", new VerifyMts7CardFactory(noKeys, null, true).create(payloads), false);
	}

	@Test
	public void backendWithUnknownRootKey() throws Exception {
		// no root keys are loaded at all: the verifier is to blame by default, as it cannot tell anything about any card
		Mts7ApduPayloads payloads = read(card -> readAll(card, null));
		IssuerSignatureProtectedHeader header = header(payloads);

		OutdatedIssuerKeysException keys = assertThrows(OutdatedIssuerKeysException.class, () -> new VerifyMts7CardFactory(noKeys).create(payloads));
		assertEquals(Long.parseLong(header.getIid()), keys.getIssuerId());
		assertEquals(header.getKid(), keys.getKeyId());

		// the card, for a verifier which is sure of its keys
		assertThrows(UnknownIssuerKeyInvalidCardMts7Exception.class,
				() -> new VerifyMts7CardFactory(noKeys, null, UnknownIssuerKeyPolicy.blameCard()).create(payloads));
	}

	@Test
	public void backendWithRootKeysWithoutTheOneOfTheCard() throws Exception {
		// root keys are loaded, but the issuer key of the card is not among them: the card is to blame by default, or the keys, which may be out of date
		Mts7ApduPayloads payloads = read(card -> readAll(card, null));
		IssuerSignatureProtectedHeader header = header(payloads);
		ParticipantPublicKeys keysOfOthers = keysOfOthers(header);

		UnknownIssuerKeyInvalidCardMts7Exception card = assertThrows(UnknownIssuerKeyInvalidCardMts7Exception.class,
				() -> new VerifyMts7CardFactory(keysOfOthers).create(payloads));
		assertEquals(Long.parseLong(header.getIid()), card.getIssuerId());
		assertEquals(header.getKid(), card.getKeyId());

		OutdatedIssuerKeysException keys = assertThrows(OutdatedIssuerKeysException.class,
				() -> new VerifyMts7CardFactory(keysOfOthers, null, UnknownIssuerKeyPolicy.blameKeys()).create(payloads));
		assertEquals(header.getKid(), keys.getKeyId());
	}

	@Test
	public void backendWithAnotherRootKey() throws Exception {
		// another key in the place of the issuer key of the card, so the issuer signature of its certificate does not verify (door 2)
		Mts7ApduPayloads payloads = read(card -> readAll(card, null));
		ParticipantPublicKeys otherKeys = otherKeys(header(payloads));

		assertThrows(TrustChainInvalidCardMts7Exception.class, () -> new VerifyMts7CardFactory(otherKeys).create(payloads));
	}

	@Test
	public void backendWithRootKeyWhichCannotBeUsed() throws Exception {
		// the issuer key of the card is among the keys, but of a type which MTS1 does not have: a problem with the verifier, not with the card
		Mts7ApduPayloads payloads = read(card -> readAll(card, null));
		ParticipantPublicKeys unusableKeys = unusableKeys(header(payloads));

		assertThrows(UnableToConstructIssuerKeyException.class, () -> new VerifyMts7CardFactory(unusableKeys).create(payloads));
	}

	@Test
	public void backendWithSignatureOfAnotherChallenge() throws Exception {
		// the signature of the card checked against another challenge than the one it signed, as for a card without the private key, such as a clone
		// (door 3)
		Mts7ApduPayloads payloads = read(card -> readAll(card, null));
		payloads.setInternalAuthenticateInput(otherChallenge(payloads.getInternalAuthenticateInput()));

		assertThrows(KeyPairInvalidCardMts7Exception.class, () -> new VerifyMts7CardFactory(signedKeys).create(payloads));
		assertThrows(KeyPairInvalidCardMts7Exception.class, () -> new VerifyKeyPairMts7CardFactory().create(payloads));
	}

	@Test
	public void backendWithCardNotCompletelyRead() throws Exception {
		// no signature, as when the card is taken away before INTERNAL AUTHENTICATE: a problem with the reader, as nothing which was read shows that the
		// card is not valid
		Mts7ApduPayloads payloads = read(card -> readAll(card, null));
		payloads.setInternalAuthenticateOutput(null);

		assertThrows(MissingCardCommandsException.class, () -> new VerifyMts7CardFactory(signedKeys).create(payloads));
		assertThrows(MissingCardCommandsException.class, () -> new VerifyKeyPairMts7CardFactory().create(payloads));
	}

	@Test
	public void backendLenient() throws Exception {
		// the details of a card, also of one which cannot be verified
		Mts7ApduPayloads payloads = read(card -> readAll(card, null));

		Mts7Card card = new LenientMts7CardFactory().create(payloads);
		log("backend, lenient", card);

		assertNotNull(card.getThumbprint());
		assertNotNull(card.getParticipantIdentifier());
		assertNotNull(card.getSerial());
	}

	@Test
	public void backendWithSuppliers() throws Exception {
		Mts7ApduPayloads payloads = read(card -> readAll(card, null));

		// before the first participant metadata set is loaded, no card can be verified, which is the problem of the verifier
		UpdatableVerifyMts7CardFactorySupplier updatable = UpdatableVerifyMts7CardFactorySupplier.newBuilder().build();
		assertThrows(OutdatedIssuerKeysException.class, () -> updatable.getVerifyMts7CardFactory().create(payloads));

		updatable.update(signedParticipants);
		assertVerified("backend, updatable supplier", updatable.getVerifyMts7CardFactory().create(payloads), true);

		DefaultVerifyMts7CardFactorySupplier fixed = new DefaultVerifyMts7CardFactorySupplier(new VerifyMts7CardFactory(signedKeys));
		assertVerified("backend, default supplier", fixed.getVerifyMts7CardFactory().create(payloads), true);
	}

	// the device: the card is verified while it is read

	@Test
	public void deviceWithRootKeys() throws Exception {
		assertVerified("device, signed root keys", readOnDevice(new VerifyTrustChainMts7ProcessorFactory(signedKeys, executor), false), true);
		assertVerified("device, unsigned root keys", readOnDevice(new VerifyTrustChainMts7ProcessorFactory(unsignedKeys, executor), false), true);
	}

	@Test
	public void deviceWithoutRootKeys() throws Exception {
		assertVerified("device, key pair only", readOnDevice(new VerifyKeyPairMts7ProcessorFactory(executor), false), false);
		assertVerified("device, trusting unknown root keys", readOnDevice(new VerifyTrustChainMts7ProcessorFactory(noKeys, null, true, executor), false),
				false);
	}

	@Test
	public void deviceWithUnknownRootKey() throws Exception {
		// no root keys are loaded at all: a problem with the verifier, which is the cause
		ExecutionException e = assertThrows(ExecutionException.class, () -> readOnDevice(new VerifyTrustChainMts7ProcessorFactory(noKeys, executor), false));
		assertInstanceOf(OutdatedIssuerKeysException.class, e.getCause());

		assertThrows(UnknownIssuerKeyInvalidCardMts7Exception.class,
				() -> readOnDevice(new VerifyTrustChainMts7ProcessorFactory(noKeys, null, UnknownIssuerKeyPolicy.blameCard(), executor), false));
	}

	@Test
	public void deviceWithRootKeysWithoutTheOneOfTheCard() throws Exception {
		ParticipantPublicKeys keysOfOthers = keysOfOthers(header(read(card -> readAll(card, null))));

		assertThrows(UnknownIssuerKeyInvalidCardMts7Exception.class,
				() -> readOnDevice(new VerifyTrustChainMts7ProcessorFactory(keysOfOthers, executor), false));

		ExecutionException e = assertThrows(ExecutionException.class,
				() -> readOnDevice(new VerifyTrustChainMts7ProcessorFactory(keysOfOthers, null, UnknownIssuerKeyPolicy.blameKeys(), executor), false));
		assertInstanceOf(OutdatedIssuerKeysException.class, e.getCause());
	}

	@Test
	public void deviceWithAnotherRootKey() throws Exception {
		ParticipantPublicKeys otherKeys = otherKeys(header(read(card -> readAll(card, null))));

		assertThrows(TrustChainInvalidCardMts7Exception.class, () -> readOnDevice(new VerifyTrustChainMts7ProcessorFactory(otherKeys, executor), false));
	}

	@Test
	public void deviceWithRootKeyWhichCannotBeUsed() throws Exception {
		ParticipantPublicKeys unusableKeys = unusableKeys(header(read(card -> readAll(card, null))));

		ExecutionException e = assertThrows(ExecutionException.class,
				() -> readOnDevice(new VerifyTrustChainMts7ProcessorFactory(unusableKeys, executor), false));
		assertInstanceOf(UnableToConstructIssuerKeyException.class, e.getCause());
	}

	@Test
	public void deviceAndBackendAgree() throws Exception {
		// what the device read is sent to the backend, which verifies it again
		InFlightMts7CardFactory factory = new InFlightMts7CardFactory(new VerifyTrustChainMts7ProcessorFactory(signedKeys, executor));

		read(card -> {
			InFlightMts7Card inFlight = factory.create(card, null);
			try {
				Mts7Card onDevice = inFlight.getMts7Card(TIMEOUT);
				Mts7Card inBackend = new VerifyMts7CardFactory(signedKeys).create(new Mts7ApduPayloadsFactory().createCard(inFlight.getMts7ApduExchanges()));

				assertVerified("device", onDevice, true);
				assertVerified("backend, from the device", inBackend, true);

				assertArrayEquals(onDevice.getThumbprint(), inBackend.getThumbprint());
				assertArrayEquals(onDevice.getSerial(), inBackend.getSerial());
				assertEquals(onDevice.getParticipantIdentifier(), inBackend.getParticipantIdentifier());
				return null;
			} finally {
				inFlight.close();
			}
		});
	}

	// a reader which has already selected the application, for example to tell an MTS7 card from other cards, hands over the response

	@Test
	public void selectApplicationSentFirst() throws Exception {
		Mts7ApduPayloads payloads = read(card -> readAll(card, card.transceive(Mts7ApduExchangesFactory.SELECT_BOB_COMMAND)));
		assertVerified("backend, select sent first", new VerifyMts7CardFactory(signedKeys).create(payloads), true);

		assertVerified("device, select sent first", readOnDevice(new VerifyTrustChainMts7ProcessorFactory(signedKeys, executor), true), true);
	}

	// an application which reads the card itself, and gives a processor what it read

	@Test
	public void processorFedByTheApplication() throws Exception {
		Mts7ApduPayloads payloads = read(card -> readAll(card, null));
		byte[] challenge = payloads.getInternalAuthenticateInput();

		for (Mts7ProcessorFactory factory : Arrays.asList(new VerifyTrustChainMts7ProcessorFactory(signedKeys, executor),
				new VerifyKeyPairMts7ProcessorFactory(executor))) {
			String name = factory.getClass().getSimpleName();

			assertVerified("processor, " + name, process(factory, payloads, challenge), factory instanceof VerifyTrustChainMts7ProcessorFactory);

			// the signature against another challenge (door 3)
			assertThrows(KeyPairInvalidCardMts7Exception.class, () -> process(factory, payloads, otherChallenge(challenge)), name);

			// no signature, as the card was not completely read: a problem with the reader
			assertThrows(MissingCardCommandsException.class, () -> process(factory, payloads, null), name);
		}
	}

	/**
	 * Give a processor the responses of the card, and the challenge which was sent with INTERNAL AUTHENTICATE, or null for none.
	 */

	private static Mts7Card process(Mts7ProcessorFactory factory, Mts7ApduPayloads payloads, byte[] challenge) throws Exception {
		Mts7Processor processor = factory.create();
		processor.start();
		try {
			processor.onSelectApplication(payloads.getSelectApplicationOutput());
			if (payloads.hasApplicationRelatedDataOutput()) {
				processor.onApplicationRelatedData(payloads.getApplicationRelatedDataOutput());
			}
			processor.onGetData(payloads.getGetDataOutput());
			if (challenge != null) {
				processor.onInternalAuthenticate(challenge, payloads.getInternalAuthenticateOutput());
			}
		} finally {
			// no more input: it verifies what it has
			processor.close();
		}
		return processor.waitForVerify(0);
	}

	@FunctionalInterface
	private interface CardAction<T> {
		T apply(Mts7Exchange card) throws Exception;
	}

	/**
	 * Connect to the card, and do something with it.
	 */

	private static <T> T read(CardAction<T> action) throws Exception {
		try (ExternalReaderCard card = connect()) {
			Card exchange = card;
			if (PRINT) {
				exchange = Mts7PrettyPrinterCard.newBuilder().withCard(card).withPrettyPrinter(Mts7TlvPrettyPrinter.getInstance()).build();
			}
			long started = System.currentTimeMillis();
			T result = action.apply(new CardExchange(exchange));
			LOGGER.info("Read the card in {} ms", System.currentTimeMillis() - started);
			return result;
		}
	}

	/**
	 * Connect to the card. A contactless card is powered up again for every test, and the reader may not be done with that when the next test connects, so
	 * a few attempts are made.
	 */

	private static ExternalReaderCard connect() throws CardException, InterruptedException {
		CardException failure = null;
		for (int attempt = 0; attempt < CONNECT_ATTEMPTS; attempt++) {
			if (attempt > 0) {
				Thread.sleep(CONNECT_PAUSE);
			}
			try {
				return READER.createCard(TIMEOUT);
			} catch (CardException e) {
				LOGGER.info("Unable to connect to the card, attempt {} of {}: {}", attempt + 1, CONNECT_ATTEMPTS, e.toString());
				if (failure != null) {
					e.addSuppressed(failure);
				}
				failure = e;
			}
		}
		throw failure;
	}

	private static Mts7ApduPayloads readAll(Mts7Exchange card, byte[] selectApplicationResponse) throws Exception {
		Mts7ApduExchanges exchanges = new Mts7ApduExchangesFactory().createCard(card, selectApplicationResponse);

		return new Mts7ApduPayloadsFactory().createCard(exchanges);
	}

	private static Mts7Card readOnDevice(Mts7ProcessorFactory processorFactory, boolean selectFirst) throws Exception {
		InFlightMts7CardFactory factory = new InFlightMts7CardFactory(processorFactory);

		return read(card -> {
			InFlightMts7Card inFlight = factory.create(card, selectFirst ? card.transceive(Mts7ApduExchangesFactory.SELECT_BOB_COMMAND) : null);
			try {
				return inFlight.getMts7Card(TIMEOUT);
			} finally {
				inFlight.close();
			}
		});
	}

	private static IssuerSignatureProtectedHeader header(Mts7ApduPayloads payloads) throws IOException {
		return new MobileTicketBundleParser().parse(payloads.getGetDataOutput()).getIssuerSignatureProtectedHeader();
	}

	private static void assertIssuerKeyKnown(ParticipantPublicKeys keys, Mts7ApduPayloads payloads) throws IOException {
		IssuerSignatureProtectedHeader header = header(payloads);
		if (!keys.hasIssuerPublicKey(Long.parseLong(header.getIid()), header.getKid())) {
			fail("The issuer key " + header.getKid() + " of participant " + header.getIid()
					+ " is not in the participant metadata. Download a current set by hand, and pass it with -Dmts7.participantMetadataJws (see the README)");
		}
	}

	// another key in the place of the issuer key of the card

	private static ParticipantPublicKeys otherKeys(IssuerSignatureProtectedHeader header) throws Exception {
		ParticipantMetadata participant = participantWithAnotherKey(Long.parseLong(header.getIid()), header.getKid(), header.getAlg());

		return ParticipantPublicKeys.newBuilder().withParticipants(Collections.singletonList(participant)).build();
	}

	// keys which are loaded, but without the issuer key of the card: its participant has another key, with another key id

	private static ParticipantPublicKeys keysOfOthers(IssuerSignatureProtectedHeader header) throws Exception {
		ParticipantMetadata participant = participantWithAnotherKey(Long.parseLong(header.getIid()), header.getKid() + "-other", header.getAlg());

		return ParticipantPublicKeys.newBuilder().withParticipants(Collections.singletonList(participant)).build();
	}

	// the key id of the issuer key of the card, with a key of a type which MTS1 does not have

	private static ParticipantPublicKeys unusableKeys(IssuerSignatureProtectedHeader header) throws Exception {
		MtbJwkPublic key = new MtbJwkPublic().kty("OKP")
				.kid(header.getKid())
				.crv("Ed25519")
				.x(Base64.getUrlEncoder().withoutPadding().encodeToString(new byte[32]));
		ParticipantMetadata participant = new ParticipantMetadata().pid(Long.parseLong(header.getIid()))
				.organisationName("Unusable key")
				.mtbPublicKeys(Collections.singletonList(key));

		return ParticipantPublicKeys.newBuilder().withParticipants(Collections.singletonList(participant)).build();
	}

	private static byte[] otherChallenge(byte[] challenge) {
		byte[] other = challenge.clone();
		other[0] ^= 0x01;
		return other;
	}

	private static ParticipantMetadata participantWithAnotherKey(long pid, String kid, String alg) throws Exception {
		MtbJwkPublic key;
		if (Mts1Algorithms.RS256.equals(alg)) {
			RSAKey other = new RSAKeyGenerator(2048).keyID(kid).generate();
			key = new MtbJwkPublic().kty("RSA").kid(kid).n(other.getModulus().toString()).e(other.getPublicExponent().toString());
		} else {
			ECKey other = new ECKeyGenerator(Curve.P_256).keyID(kid).generate();
			key = new MtbJwkPublic().kty("EC").kid(kid).crv("P-256").x(other.getX().toString()).y(other.getY().toString());
		}
		return new ParticipantMetadata().pid(pid).organisationName("Another key").mtbPublicKeys(Collections.singletonList(key));
	}

	private static void assertVerified(String way, Mts7Card card, boolean trustChain) {
		log(way, card);

		assertTrue(card.isVerifiedPrivateKeyPresent(), way);
		assertEquals(trustChain, card.isVerifiedTrustChain(), way);
		assertNotNull(card.getThumbprint(), way);
		assertNotNull(card.getParticipantIdentifier(), way);
		assertNotNull(card.getSerial(), way);
	}

	private static void log(String way, Mts7Card card) {
		byte[] thumbprint = card.getThumbprint();
		byte[] serial = card.getSerial();
		LOGGER.info("{}: participant {}, serial {}, thumbprint {}, private key verified {}, trust chain verified {}, signature counter {}, status {}", way,
				card.getParticipantIdentifier(), serial != null ? new BigInteger(1, serial) : null,
				thumbprint != null ? Base64.getEncoder().encodeToString(thumbprint) : null, card.isVerifiedPrivateKeyPresent(), card.isVerifiedTrustChain(),
				card.getSignatureCounter(), card.getLifeCycleStatus());
	}

	private static class CardExchange implements Mts7Exchange {

		private final Card card;

		CardExchange(Card card) {
			this.card = card;
		}

		@Override
		public byte[] getTagId() {
			return null;
		}

		@Override
		public byte[] transceive(byte[] command) throws IOException {
			return card.transceive(command);
		}
	}
}
