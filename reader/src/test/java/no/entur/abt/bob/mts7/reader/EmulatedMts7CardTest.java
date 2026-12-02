package no.entur.abt.bob.mts7.reader;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.List;
import java.util.function.Supplier;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.api.ReaderMts7Exception;
import no.entur.abt.bob.mts7.api.UnableToSelectApplicationException;
import no.entur.abt.bob.mts7.api.UnexpectedCardResponseException;
import no.entur.abt.bob.mts7.core.Mts7ApduPayloadsFactory;
import no.entur.abt.bob.mts7.core.Mts7Card;
import no.entur.abt.bob.mts7.core.LifecycleStatus;
import no.entur.abt.bob.mts7.core.VerifyMts7CardFactory;
import no.entur.abt.bob.mts7.core.exception.KeyPairInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.NonCompliantIccKeyInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.TrustChainInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.UnknownIssuerKeyInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.pki.ParticipantPublicKeys;
import no.entur.abt.bob.mts7.mtb.CborArrayLengthEncoding;
import no.entur.abt.bob.mts7.mtb.TokenPublicKey;
import no.entur.abt.bob.mts7.reader.processor.VerifyKeyPairMts7ProcessorFactory;
import no.entur.abt.bob.mts7.reader.processor.VerifyTrustChainMts7ProcessorFactory;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchange;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;
import no.entur.abt.bob.mts7.simple.reader.DefaultMts7Exchange;
import no.entur.abt.bob.mts7.simple.reader.Mts7ApduExchangesFactory;
import no.entur.abt.bob.mts7.test.emulator.Mts7CardResources;
import no.entur.abt.bob.mts7.test.SimulatedCard;
import no.entur.abt.bob.mts7.test.emulator.EmulatedMts7Card;
import no.entur.abt.bob.mts7.test.emulator.EmulatedMts7CardIssuer;
import no.entur.abt.bob.mts7.test.util.MockRandomFactory;

/**
 * The emulated card, which has keys of its own: a valid card is verified with any challenge, on the backend and on the device, and a card which is forged,
 * cloned or not as specified is blamed for that, in the same way on both.
 */

public class EmulatedMts7CardTest extends AbstractExecutorTest {

	private static EmulatedMts7CardIssuer ecIssuer;
	private static EmulatedMts7CardIssuer rsaIssuer;
	private static KeyPair rsaCardKeyPair;
	private static ParticipantPublicKeys keys;

	@BeforeAll
	public static void createIssuers() throws Exception {
		ecIssuer = EmulatedMts7CardIssuer.ec(10, "10:1");
		rsaIssuer = EmulatedMts7CardIssuer.rsa(11, "11:1");
		rsaCardKeyPair = EmulatedMts7CardIssuer.generateRsaKeyPair();
		keys = EmulatedMts7CardReader.keys(ecIssuer, rsaIssuer);
	}

	/**
	 * Read a new card in both ways, with a challenge which is random.
	 *
	 * @return the results from the backend and from the device
	 */

	private Object[] read(Supplier<EmulatedMts7Card> card) {
		Object backend = EmulatedMts7CardReader.readOnBackend(new DefaultMts7Card(card.get()), keys, new SecureRandom());
		Object device = EmulatedMts7CardReader.readOnDevice(new DefaultMts7Card(card.get()), keys, new SecureRandom(), executor);

		return new Object[] { backend, device };
	}

	// a card which answers every command as a valid card does
	private static EmulatedMts7Card card(Mts7CardResources.Builder resources) {
		return EmulatedMts7Card.newBuilder(resources.build()).build();
	}

	// the certificate of a card, without its private key
	private static EmulatedMts7Card cloned(Mts7CardResources.Builder builder) {
		Mts7CardResources resources = builder.build();

		return EmulatedMts7Card.newBuilder(resources).withInternalAuthenticate(authenticate -> authenticate.cloned()).build();
	}

	private void assertVerified(String name, Supplier<EmulatedMts7Card> card) {
		for (Object result : read(card)) {
			Mts7Card verified = assertInstanceOf(Mts7Card.class, result, name);
			assertTrue(verified.isVerifiedPrivateKeyPresent(), name);
			assertTrue(verified.isVerifiedTrustChain(), name);
		}
	}

	private void assertThrown(String name, Class<? extends Exception> expected, Supplier<EmulatedMts7Card> card) {
		for (Object result : read(card)) {
			assertEquals(expected, result.getClass(), name + ": " + EmulatedMts7CardReader.describe(result));
		}
	}

	@Test
	public void testValidCardIsVerified() throws Exception {
		assertVerified("EC card, EC issuer", () -> card(Mts7CardResources.newBuilder(ecIssuer)));
		assertVerified("RSA card, EC issuer", () -> card(Mts7CardResources.newBuilder(ecIssuer).withKeyPair(rsaCardKeyPair)));
		assertVerified("EC card, RSA issuer", () -> card(Mts7CardResources.newBuilder(rsaIssuer)));
		assertVerified("RSA card, RSA issuer", () -> card(Mts7CardResources.newBuilder(rsaIssuer).withKeyPair(rsaCardKeyPair)));
	}

	@Test
	public void testValidCardIsVerifiedHoweverItIsRead() throws Exception {
		assertVerified("without extended length", () -> card(Mts7CardResources.newBuilder(ecIssuer).withExtendedLength(false)));
		assertVerified("response chaining", () -> card(Mts7CardResources.newBuilder(ecIssuer).withExtendedLength(false).withMaximumResponseLength(50)));
		assertVerified("response chaining of an RSA card",
				() -> card(Mts7CardResources.newBuilder(rsaIssuer).withKeyPair(rsaCardKeyPair).withMaximumResponseLength(100)));
		assertVerified("without file management data", () -> EmulatedMts7Card.newBuilder(Mts7CardResources.newBuilder(ecIssuer).build()).withSelectApplication(select -> select.empty()).build());
	}

	@Test
	public void testCardDetails() throws Exception {
		for (Object result : read(() -> card(Mts7CardResources.newBuilder(ecIssuer).withParticipantId(36).withSerial(123456789L).withSignatureCounter(7)))) {
			Mts7Card card = assertInstanceOf(Mts7Card.class, result);
			assertEquals(36, card.getParticipantIdentifier());
			assertEquals(123456789L, new java.math.BigInteger(1, card.getSerial()).longValue());
		}
	}

	@Test
	public void testCardDoesNotExceedTheResponseLengthWhichItSays() throws Exception {
		// the card says how long its responses may be in its application-related data; an RSA issuer makes for the longest MTB
		for (int maximumResponseLength : new int[] { 50, 256, 1024 }) {
			for (boolean extendedLength : new boolean[] { false, true }) {
				String name = "maximum " + maximumResponseLength + ", extended length " + extendedLength;

				EmulatedMts7Card card = card(Mts7CardResources.newBuilder(rsaIssuer)
						.withKeyPair(rsaCardKeyPair)
						.withExtendedLength(extendedLength)
						.withMaximumResponseLength(maximumResponseLength));
				RecordingCard recording = new RecordingCard(card);

				Mts7Card verified = assertInstanceOf(Mts7Card.class, EmulatedMts7CardReader.readOnBackend(recording, keys, new SecureRandom()), name);
				assertTrue(verified.isVerifiedTrustChain(), name);

				assertTrue(recording.longestResponse <= verified.getMaximumResponseApduLength(),
						name + ": response of " + recording.longestResponse + " bytes, maximum " + verified.getMaximumResponseApduLength());
				// and it is not said to be longer than it can be
				assertTrue(verified.getMaximumResponseApduLength() <= Math.max(maximumResponseLength, 256) + 2, name);
			}
		}
	}

	private static class RecordingCard extends DefaultMts7Card {

		private int longestResponse;
		// a response with more data than the command asked for (Ne), if any
		private String longerThanAskedFor;

		RecordingCard(EmulatedMts7Card card) {
			super(card);
		}

		@Override
		public byte[] transceive(byte[] data) throws java.io.IOException {
			byte[] response = super.transceive(data);
			longestResponse = Math.max(longestResponse, response.length);

			// Le is the last byte of a short command, where 0 is 256
			int ne = SimulatedCard.isExtendedLength(data) ? SimulatedCard.getNe(data) : (data[data.length - 1] == 0 ? 256 : data[data.length - 1] & 0xFF);
			if (response.length - 2 > ne && longerThanAskedFor == null) {
				longerThanAskedFor = (response.length - 2) + " bytes to a command which asked for " + ne;
			}
			return response;
		}
	}

	@Test
	public void testForgedCard() throws Exception {
		// signed by someone else than the issuer which the certificate names (door 2)
		assertThrown("impostor", TrustChainInvalidCardMts7Exception.class, () -> card(Mts7CardResources.newBuilder(ecIssuer).withSigner(ecIssuer.impostor())));
		assertThrown("RSA impostor", TrustChainInvalidCardMts7Exception.class,
				() -> card(Mts7CardResources.newBuilder(rsaIssuer).withSigner(rsaIssuer.impostor())));

		// the certificate was changed after it was signed: the last byte of it is of the issuer signature
		assertThrown("changed signature", TrustChainInvalidCardMts7Exception.class,
				() -> card(Mts7CardResources.newBuilder(ecIssuer).withChangedIssuerSignature()));

		// or the card returns another certificate than its own: here one of another card, which it does not have the private key for
		assertThrown("certificate of another card", KeyPairInvalidCardMts7Exception.class, () -> {
			byte[] other = Mts7CardResources.newBuilder(ecIssuer).build().getMobileTicketBundle();
			return EmulatedMts7Card.newBuilder(Mts7CardResources.newBuilder(ecIssuer).build()).withGetMobileTicketBundle(mtb -> mtb.valid(other)).build();
		});

		// an issuer key which the verifier has not heard of, while it has keys
		assertThrown("unknown key id", UnknownIssuerKeyInvalidCardMts7Exception.class,
				() -> card(Mts7CardResources.newBuilder(ecIssuer).withKeyId("10:2")));
		assertThrown("unknown issuer", UnknownIssuerKeyInvalidCardMts7Exception.class,
				() -> card(Mts7CardResources.newBuilder(EmulatedMts7CardIssuer.ec(12, "12:1"))));
	}

	@Test
	public void testClonedCard() throws Exception {
		// the certificate of a card, without its private key (door 3)
		assertThrown("another private key", KeyPairInvalidCardMts7Exception.class,
				() -> cloned(Mts7CardResources.newBuilder(ecIssuer)));
		assertThrown("another RSA private key", KeyPairInvalidCardMts7Exception.class,
				() -> cloned(Mts7CardResources.newBuilder(ecIssuer).withKeyPair(rsaCardKeyPair)));
	}

	@Test
	public void testReplayedSignature() throws Exception {
		// the signature of an earlier challenge: the first read is verified, the next is not
		for (boolean device : new boolean[] { false, true }) {
			EmulatedMts7Card card = EmulatedMts7Card.newBuilder(Mts7CardResources.newBuilder(ecIssuer)).withInternalAuthenticate(authenticate -> authenticate.replayed()).build();

			assertInstanceOf(Mts7Card.class, read(card, device), "first read");
			assertEquals(KeyPairInvalidCardMts7Exception.class, read(card, device).getClass(), "second read");
		}
	}

	private Object read(EmulatedMts7Card card, boolean device) {
		if (device) {
			return EmulatedMts7CardReader.readOnDevice(new DefaultMts7Card(card), keys, new SecureRandom(), executor);
		}
		return EmulatedMts7CardReader.readOnBackend(new DefaultMts7Card(card), keys, new SecureRandom());
	}

	@Test
	public void testCertificateWhichIsNotAsSpecifiedButSignedByTheIssuer() throws Exception {
		// the issuer signature is valid, so only the content of the certificate is to blame
		assertThrown("alg which MTS1 does not have", InvalidCardMts7Exception.class,
				() -> card(Mts7CardResources.newBuilder(ecIssuer).withAlgorithm("HS256")));
		assertThrown("issuer id which is not a number", InvalidCardMts7Exception.class,
				() -> card(Mts7CardResources.newBuilder(ecIssuer).withIssuerId("1x")));
		assertThrown("curve which MTS7 does not have", NonCompliantIccKeyInvalidCardMts7Exception.class,
				() -> card(Mts7CardResources.newBuilder(ecIssuer).withCurve("P-384")));
		assertThrown("key type which MTS7 does not have", NonCompliantIccKeyInvalidCardMts7Exception.class,
				() -> card(Mts7CardResources.newBuilder(ecIssuer).withKeyType("XX")));
	}

	@Test
	public void testIncompleteReadIsBlamedOnTheReader() throws Exception {
		// A backend which is sent a read without all of the commands blames the reader for that, whatever the card is: here a forged card, read up to
		// its certificate, but not asked to sign.
		Mts7ApduPayloadsFactory payloadsFactory = new Mts7ApduPayloadsFactory();

		// select and the MTB
		DefaultMts7Exchange two = new DefaultMts7Exchange(new DefaultMts7Card(card(Mts7CardResources.newBuilder(ecIssuer).withSigner(ecIssuer.impostor()))));
		two.transceive(Mts7ApduExchangesFactory.SELECT_BOB_COMMAND);
		two.transceive(Mts7ApduExchangesFactory.GET_NEXT_DATA_COMMAND);
		assertEquals(2, two.getExchanges().size());
		assertThrows(ReaderMts7Exception.class, () -> payloadsFactory.createCard(two));

		// select, the application-related data and the MTB
		DefaultMts7Exchange three = new DefaultMts7Exchange(new DefaultMts7Card(
				EmulatedMts7Card.newBuilder(Mts7CardResources.newBuilder(ecIssuer).withSigner(ecIssuer.impostor()).build())
						.withSelectApplication(select -> select.empty())
						.build()));
		three.transceive(Mts7ApduExchangesFactory.SELECT_BOB_COMMAND);
		three.transceive(Mts7ApduExchangesFactory.GET_APPLICATION_RELATED_DATA_COMMAND);
		three.transceive(Mts7ApduExchangesFactory.GET_NEXT_DATA_COMMAND);
		assertEquals(3, three.getExchanges().size());
		assertThrows(ReaderMts7Exception.class, () -> payloadsFactory.createCard(three));
	}

	@Test
	public void testCertificateWithoutWhatIsRequired() throws Exception {
		assertThrown("without alg", InvalidCardMts7Exception.class, () -> card(Mts7CardResources.newBuilder(ecIssuer).withoutAlgorithm()));
		assertThrown("without tpk", NonCompliantIccKeyInvalidCardMts7Exception.class,
				() -> card(Mts7CardResources.newBuilder(ecIssuer).withoutTokenPublicKey()));
		assertThrown("without iid", InvalidCardMts7Exception.class, () -> card(Mts7CardResources.newBuilder(ecIssuer).withIssuerId(null)));
		assertThrown("without kid", InvalidCardMts7Exception.class, () -> card(Mts7CardResources.newBuilder(ecIssuer).withKeyId(null)));

		// MTS7 has RSA keys of 2048 bits. The certificate names a modulus of 1024 bits; no such key is made, as the key of the card is rejected before
		// anything is verified with it.
		TokenPublicKey shortKey = new TokenPublicKey();
		shortKey.setKty("RSA");
		shortKey.setN(EmulatedMts7CardIssuer.toBase64Url(BigInteger.ONE.shiftLeft(1023).add(BigInteger.ONE), 0));
		shortKey.setE(EmulatedMts7CardIssuer.toBase64Url(BigInteger.valueOf(65537), 0));
		assertThrown("RSA key of 1024 bits", NonCompliantIccKeyInvalidCardMts7Exception.class,
				() -> card(Mts7CardResources.newBuilder(ecIssuer).withTokenPublicKey(shortKey)));
	}

	@Test
	public void testApplicationRelatedData() throws Exception {
		// 5 is the operational state, of a card which is personalised
		for (Object result : read(() -> card(Mts7CardResources.newBuilder(ecIssuer).withLifecycleStatus(0x05)))) {
			assertEquals(LifecycleStatus.OPERATIONAL, assertInstanceOf(Mts7Card.class, result).getLifeCycleStatus());
		}
		for (Object result : read(() -> card(Mts7CardResources.newBuilder(ecIssuer).withLifecycleStatus(null)))) {
			assertInstanceOf(Mts7Card.class, result);
		}

		// an application identifier which is too short for the participant identifier and the serial
		assertThrown("short application identifier", InvalidCardMts7Exception.class, () -> card(
				Mts7CardResources.newBuilder(ecIssuer).withApplicationIdentifier(new byte[] { (byte) 0xA0, 0x00, 0x00, 0x07, (byte) 0x81, 0x01, 0x01 })));
	}

	@Test
	public void testCardWhichIsTheSameEveryTime() throws Exception {
		// with the same seed: the same issuer, the same card, and the same signature of the same challenge
		byte[][] mtb = new byte[2][];
		byte[][] signature = new byte[2][];
		for (int i = 0; i < 2; i++) {
			EmulatedMts7CardIssuer issuer = EmulatedMts7CardIssuer.ec(10, "10:1", EmulatedMts7CardIssuer.random(1));
			Mts7CardResources resources = Mts7CardResources.newBuilder(issuer).withRandom(EmulatedMts7CardIssuer.random(2)).build();
			EmulatedMts7Card card = EmulatedMts7Card.newBuilder(resources).build();

			mtb[i] = resources.getMobileTicketBundle();
			List<Mts7ApduExchange> exchanges = card.read(MockRandomFactory.newInstance(new byte[32])).getExchanges();
			signature[i] = exchanges.get(exchanges.size() - 1).getResponse();

			// and it is a valid card
			ParticipantPublicKeys issuerKeys = EmulatedMts7CardReader.keys(issuer);
			Mts7Card verified = assertInstanceOf(Mts7Card.class,
					EmulatedMts7CardReader.readOnBackend(EmulatedMts7Card.newBuilder(resources).build(), issuerKeys, new SecureRandom()));
			assertTrue(verified.isVerifiedTrustChain());
		}
		assertArrayEquals(mtb[0], mtb[1]);
		assertArrayEquals(signature[0], signature[1]);

		// another seed, another card
		Mts7CardResources other = Mts7CardResources.newBuilder(EmulatedMts7CardIssuer.ec(10, "10:1", EmulatedMts7CardIssuer.random(1))).withRandom(EmulatedMts7CardIssuer.random(3)).build();
		assertFalse(Arrays.equals(mtb[0], other.getMobileTicketBundle()));
	}

	@Test
	public void testReadForTheBackend() throws Exception {
		// the card reads itself as a reader does, which gives what a device sends to a backend
		Mts7ApduExchanges exchanges = card(Mts7CardResources.newBuilder(ecIssuer)).read();

		Mts7Card verified = new VerifyMts7CardFactory(keys).create(new Mts7ApduPayloadsFactory().createCard(exchanges));
		assertTrue(verified.isVerifiedPrivateKeyPresent());
		assertTrue(verified.isVerifiedTrustChain());
	}

	@Test
	public void testStatusWord() throws Exception {
		// any status word to any command; 6A88 to GET NEXT DATA is a card without an MTB, although it must have one
		assertThrown("no MTB", UnexpectedCardResponseException.class,
				() -> EmulatedMts7Card.newBuilder(Mts7CardResources.newBuilder(ecIssuer).build())
						.withGetMobileTicketBundle(mtb -> mtb.statusWord(0x6A88))
						.build());
		assertThrown("conditions of use not satisfied", UnexpectedCardResponseException.class,
				() -> EmulatedMts7Card.newBuilder(Mts7CardResources.newBuilder(ecIssuer).build())
						.withInternalAuthenticate(authenticate -> authenticate.statusWord(0x6985))
						.build());
		assertThrown("file not found", UnableToSelectApplicationException.class,
				() -> EmulatedMts7Card.newBuilder(Mts7CardResources.newBuilder(ecIssuer).build())
						.withSelectApplication(select -> select.statusWord(0x6A82))
						.build());
		assertThrown("no application-related data", UnexpectedCardResponseException.class,
				() -> EmulatedMts7Card.newBuilder(Mts7CardResources.newBuilder(ecIssuer).build())
						.withSelectApplication(select -> select.empty())
						.withGetApplicationRelatedData(data -> data.statusWord(0x6A88))
						.build());
	}

	@Test
	public void testProcessorFedWithWhatIsRead() throws Exception {
		Mts7Card verified = EmulatedMts7CardReader
				.process(new VerifyTrustChainMts7ProcessorFactory(keys, executor).create(), card(Mts7CardResources.newBuilder(ecIssuer)))
				.waitForVerify(0);
		assertTrue(verified.isVerifiedPrivateKeyPresent());
		assertTrue(verified.isVerifiedTrustChain());

		Mts7Card keyPairOnly = EmulatedMts7CardReader
				.process(new VerifyKeyPairMts7ProcessorFactory(executor).create(), card(Mts7CardResources.newBuilder(ecIssuer)))
				.waitForVerify(0);
		assertTrue(keyPairOnly.isVerifiedPrivateKeyPresent());
		assertFalse(keyPairOnly.isVerifiedTrustChain());

		assertThrows(TrustChainInvalidCardMts7Exception.class,
				() -> EmulatedMts7CardReader
						.process(new VerifyTrustChainMts7ProcessorFactory(keys, executor).create(),
								card(Mts7CardResources.newBuilder(ecIssuer).withSigner(ecIssuer.impostor())))
						.waitForVerify(0));
	}

	@Test
	public void testWhatAVerifierReadsFromTheCard() throws Exception {
		// the resources say what a verifier is to find, so that a test need not have it as constants
		for (KeyPair keyPair : new KeyPair[] { EmulatedMts7CardIssuer.generateEcKeyPair(), rsaCardKeyPair }) {
			Mts7CardResources resources = Mts7CardResources.newBuilder(ecIssuer)
					.withKeyPair(keyPair)
					.withParticipantId(36)
					.withSerial(0x0114C5C31EBBL)
					.withSignatureCounter(7)
					.build();

			for (Object result : read(() -> EmulatedMts7Card.newBuilder(resources).build())) {
				Mts7Card card = assertInstanceOf(Mts7Card.class, result);

				assertEquals(resources.getParticipantId(), card.getParticipantIdentifier());
				assertArrayEquals(resources.getSerial(), card.getSerial());
				// worked out by the emulator on its own, and by the library
				assertArrayEquals(resources.getThumbprint(), card.getThumbprint());
				assertEquals(16, card.getThumbprint().length);
			}
		}
	}

	@Test
	public void testEveryResponseInParts() throws Exception {
		// a card may return any response with response chaining, not only its MTB
		for (KeyPair keyPair : new KeyPair[] { EmulatedMts7CardIssuer.generateEcKeyPair(), rsaCardKeyPair }) {
			for (int partLength : new int[] { 4, 16, 100 }) {
				String name = keyPair.getPublic().getAlgorithm() + " card, parts of " + partLength;

				assertVerified(name, () -> EmulatedMts7Card.newBuilder(Mts7CardResources.newBuilder(ecIssuer).withKeyPair(keyPair).build())
						.withSelectApplication(select -> select.inParts(partLength))
						.withGetMobileTicketBundle(mtb -> mtb.inParts(partLength))
						.withInternalAuthenticate(authenticate -> authenticate.inParts(partLength))
						.build());

				// and the application-related data, which the reader asks for when the select application response does not have it
				assertVerified(name + ", application-related data", () -> EmulatedMts7Card
						.newBuilder(Mts7CardResources.newBuilder(ecIssuer).withKeyPair(keyPair).build())
						.withSelectApplication(select -> select.empty())
						.withGetApplicationRelatedData(data -> data.inParts(partLength))
						.build());
			}
		}
	}

	@Test
	public void testTooManyPartsIsCardProblem() throws Exception {
		// the reader gives up after 256 GET RESPONSE commands: the MTB of an RSA card, a byte at a time, takes more
		assertThrown("a byte at a time", UnexpectedCardResponseException.class,
				() -> EmulatedMts7Card.newBuilder(Mts7CardResources.newBuilder(ecIssuer).withKeyPair(rsaCardKeyPair).build())
						.withGetMobileTicketBundle(mtb -> mtb.inParts(1))
						.build());
	}

	@Test
	public void testCardWhichOnlySignsWhenAskedForTheExactLength() throws Exception {
		for (KeyPair keyPair : new KeyPair[] { EmulatedMts7CardIssuer.generateEcKeyPair(), rsaCardKeyPair }) {
			String name = keyPair.getPublic().getAlgorithm() + " card";

			assertVerified(name, () -> EmulatedMts7Card.newBuilder(Mts7CardResources.newBuilder(ecIssuer).withKeyPair(keyPair).build())
					.withInternalAuthenticate(authenticate -> authenticate.exactLe())
					.build());
			// and then returns its signature in parts
			assertVerified(name + ", in parts", () -> EmulatedMts7Card.newBuilder(Mts7CardResources.newBuilder(ecIssuer).withKeyPair(keyPair).build())
					.withInternalAuthenticate(authenticate -> authenticate.exactLe().inParts(20))
					.build());
		}
	}

	@Test
	public void testResponseWithoutStatusWord() throws Exception {
		// a single byte is what the card sent, so the card is to blame
		assertThrown("select", UnableToSelectApplicationException.class,
				() -> EmulatedMts7Card.newBuilder(Mts7CardResources.newBuilder(ecIssuer).build())
						.withSelectApplication(select -> select.withoutStatusWord())
						.build());
		assertThrown("application-related data", UnexpectedCardResponseException.class,
				() -> EmulatedMts7Card.newBuilder(Mts7CardResources.newBuilder(ecIssuer).build())
						.withSelectApplication(select -> select.empty())
						.withGetApplicationRelatedData(data -> data.withoutStatusWord())
						.build());
		assertThrown("MTB", UnexpectedCardResponseException.class,
				() -> EmulatedMts7Card.newBuilder(Mts7CardResources.newBuilder(ecIssuer).build())
						.withGetMobileTicketBundle(mtb -> mtb.withoutStatusWord())
						.build());
		assertThrown("signature", UnexpectedCardResponseException.class,
				() -> EmulatedMts7Card.newBuilder(Mts7CardResources.newBuilder(ecIssuer).build())
						.withInternalAuthenticate(authenticate -> authenticate.withoutStatusWord())
						.build());
	}

	@Test
	public void testResponseOfItsOwn() throws Exception {
		// a select application response which is valid, but without the application-related data: the reader asks for it
		assertVerified("FCI without the application-related data", () -> EmulatedMts7Card.newBuilder(Mts7CardResources.newBuilder(ecIssuer).build())
				.withSelectApplication(select -> select.response(new byte[] { 0x6F, 0x03, (byte) 0x84, 0x01, 0x00, (byte) 0x90, 0x00 }))
				.build());
	}

	@Test
	public void testEndlessWithData() throws Exception {
		// the card keeps returning data, and that there is more: the reader gives up, also when what it gets looks like a response
		for (int dataLength : new int[] { 0, 1, 200 }) {
			EmulatedMts7Card card = EmulatedMts7Card.newBuilder(Mts7CardResources.newBuilder(ecIssuer).build())
					.withGetMobileTicketBundle(mtb -> mtb.endless(dataLength))
					.build();

			Object result = EmulatedMts7CardReader.readOnBackend(card, keys, new SecureRandom());
			assertEquals(UnexpectedCardResponseException.class, result.getClass(), "data of " + dataLength + " bytes");
			assertTrue(card.getCommands().size() < 300, card.getCommands().size() + " commands");
		}
	}

	@Test
	public void testInPartsOfAResponseWhichIsAlreadyInParts() throws Exception {
		// the MTB handler returns parts of 50 bytes itself, and each of them is returned in parts of 10
		EmulatedMts7Card card = EmulatedMts7Card
				.newBuilder(Mts7CardResources.newBuilder(ecIssuer).withExtendedLength(false).withMaximumResponseLength(50).build())
				.withSelectApplication(select -> select.inParts(10))
				.withGetMobileTicketBundle(mtb -> mtb.inParts(10))
				.withInternalAuthenticate(authenticate -> authenticate.inParts(10))
				.build();
		RecordingCard recording = new RecordingCard(card);

		Mts7Card verified = assertInstanceOf(Mts7Card.class, EmulatedMts7CardReader.readOnBackend(recording, keys, new SecureRandom()));
		assertTrue(verified.isVerifiedTrustChain());
		// ten bytes of data and the status word
		assertEquals(12, recording.longestResponse);
	}

	@Test
	public void testMajorVersionOfAnyLength() throws Exception {
		// 24 bytes and more have their length in a byte of its own
		for (String majorVersion : new String[] { "2", "12345678901234567890123", "123456789012345678901234", "version with æøå, which is more bytes than characters" }) {
			Object result = EmulatedMts7CardReader.readOnBackend(card(Mts7CardResources.newBuilder(ecIssuer).withMajorVersion(majorVersion)), keys,
					new SecureRandom());

			InvalidCardMts7Exception e = assertInstanceOf(InvalidCardMts7Exception.class, result, majorVersion);
			// the verifier read the version which was written
			assertTrue(e.getMessage().contains("Major version " + majorVersion + " "), e.getMessage());
		}
	}

	@Test
	public void testRetriedDoesNotReturnMoreThanItAskedFor() throws Exception {
		// the card asks for the Le of its signature: 64 bytes for an EC key, and 256 for an RSA key
		for (KeyPair keyPair : new KeyPair[] { EmulatedMts7CardIssuer.generateEcKeyPair(), rsaCardKeyPair }) {
			String name = keyPair.getPublic().getAlgorithm() + " card";

			RecordingCard recording = new RecordingCard(EmulatedMts7Card.newBuilder(Mts7CardResources.newBuilder(ecIssuer).withKeyPair(keyPair).build())
					.withInternalAuthenticate(authenticate -> authenticate.retried())
					.build());

			Mts7Card verified = assertInstanceOf(Mts7Card.class, EmulatedMts7CardReader.readOnBackend(recording, keys, new SecureRandom()), name);
			assertTrue(verified.isVerifiedPrivateKeyPresent(), name);
			assertNull(recording.longerThanAskedFor, name);
		}
	}

	@Test
	public void testArrayLengthEncoding() throws Exception {
		// MTS1 section 2.3: the issuer signs the array in the representation of the Issuer Signed Ticket Bundle, whichever it is. The emulator encodes
		// both itself, and the library verifies them.
		for (CborArrayLengthEncoding encoding : new CborArrayLengthEncoding[] { CborArrayLengthEncoding.ONE_BYTE, CborArrayLengthEncoding.TWO_BYTES,
				CborArrayLengthEncoding.THREE_BYTES, CborArrayLengthEncoding.INDEFINITE_LENGTH }) {
			assertVerified(encoding.name(), () -> card(Mts7CardResources.newBuilder(ecIssuer).withArrayLengthEncoding(encoding)));
			assertVerified(encoding.name() + ", RSA issuer", () -> card(Mts7CardResources.newBuilder(rsaIssuer).withArrayLengthEncoding(encoding)));
		}
	}

	@Test
	public void testIssuerSignatureWhichIsNotOfTheCertificate() throws Exception {
		byte[] garbage = new byte[64];
		Arrays.fill(garbage, (byte) 0x42);
		assertThrown("garbage", TrustChainInvalidCardMts7Exception.class, () -> card(Mts7CardResources.newBuilder(ecIssuer).withIssuerSignature(garbage)));

		// of another certificate of the same issuer
		Mts7CardResources other = Mts7CardResources.newBuilder(ecIssuer).build();
		assertEquals(64, other.getIssuerSignature().length);
		assertThrown("of another certificate", TrustChainInvalidCardMts7Exception.class,
				() -> card(Mts7CardResources.newBuilder(ecIssuer).withIssuerSignature(other.getIssuerSignature())));

		// what the issuer signed is not the array of the header and the Ticket Bundle
		assertThrown("over the elements joined together", TrustChainInvalidCardMts7Exception.class,
				() -> card(Mts7CardResources.newBuilder(ecIssuer).withIssuerSignatureOverConcatenatedElements()));
		assertThrown("over the header only", TrustChainInvalidCardMts7Exception.class,
				() -> card(Mts7CardResources.newBuilder(ecIssuer).withIssuerSignatureOverHeaderOnly()));
	}
}
