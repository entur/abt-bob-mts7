package no.entur.abt.bob.mts7.reader;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.KeyPair;
import java.security.SecureRandom;
import java.util.function.Supplier;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.api.ReaderMts7Exception;
import no.entur.abt.bob.mts7.core.Mts7ApduPayloadsFactory;
import no.entur.abt.bob.mts7.core.Mts7Card;
import no.entur.abt.bob.mts7.core.exception.KeyPairInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.NonCompliantIccKeyInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.TrustChainInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.UnknownIssuerKeyInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.pki.ParticipantPublicKeys;
import no.entur.abt.bob.mts7.simple.reader.DefaultMts7Exchange;
import no.entur.abt.bob.mts7.simple.reader.Mts7ApduExchangesFactory;
import no.entur.abt.bob.mts7.test.emulator.Mts7CardResources;
import no.entur.abt.bob.mts7.test.emulator.EmulatedMts7Card;
import no.entur.abt.bob.mts7.test.emulator.TestIssuer;
import no.entur.abt.bob.mts7.test.emulator.authenticate.ClonedInternalAuthenticate;
import no.entur.abt.bob.mts7.test.emulator.authenticate.ReplayedInternalAuthenticate;
import no.entur.abt.bob.mts7.test.emulator.mtb.ValidGetMobileTicketBundle;
import no.entur.abt.bob.mts7.test.emulator.select.EmptySelectApplication;

/**
 * The emulated card, which has keys of its own: a valid card is verified with any challenge, on the backend and on the device, and a card which is forged,
 * cloned or not as specified is blamed for that, in the same way on both.
 */

public class EmulatedMts7CardTest extends AbstractExecutorTest {

	private static TestIssuer ecIssuer;
	private static TestIssuer rsaIssuer;
	private static KeyPair rsaCardKeyPair;
	private static ParticipantPublicKeys keys;

	@BeforeAll
	public static void createIssuers() throws Exception {
		ecIssuer = TestIssuer.ec(10, "10:1");
		rsaIssuer = TestIssuer.rsa(11, "11:1");
		rsaCardKeyPair = TestIssuer.generateRsaKeyPair();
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

		return EmulatedMts7Card.newBuilder(resources).withInternalAuthenticate(new ClonedInternalAuthenticate(resources)).build();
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
		assertVerified("without file management data", () -> EmulatedMts7Card.newBuilder(Mts7CardResources.newBuilder(ecIssuer).build()).withSelectApplication(new EmptySelectApplication()).build());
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

		RecordingCard(EmulatedMts7Card card) {
			super(card);
		}

		@Override
		public byte[] transceive(byte[] data) throws java.io.IOException {
			byte[] response = super.transceive(data);
			longestResponse = Math.max(longestResponse, response.length);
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
		assertThrown("changed signature", TrustChainInvalidCardMts7Exception.class, () -> {
			Mts7CardResources resources = Mts7CardResources.newBuilder(ecIssuer).build();
			byte[] changed = resources.getMobileTicketBundle();
			changed[changed.length - 1] ^= 0x01;
			return EmulatedMts7Card.newBuilder(resources).withGetMobileTicketBundle(new ValidGetMobileTicketBundle(resources, changed)).build();
		});

		// an issuer key which the verifier has not heard of, while it has keys
		assertThrown("unknown key id", UnknownIssuerKeyInvalidCardMts7Exception.class,
				() -> card(Mts7CardResources.newBuilder(ecIssuer).withKeyId("10:2")));
		assertThrown("unknown issuer", UnknownIssuerKeyInvalidCardMts7Exception.class,
				() -> card(Mts7CardResources.newBuilder(TestIssuer.ec(12, "12:1"))));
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
			Mts7CardResources resources = Mts7CardResources.newBuilder(ecIssuer).build();
			EmulatedMts7Card card = EmulatedMts7Card.newBuilder(resources).withInternalAuthenticate(new ReplayedInternalAuthenticate(resources)).build();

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
						.withSelectApplication(new EmptySelectApplication())
						.build()));
		three.transceive(Mts7ApduExchangesFactory.SELECT_BOB_COMMAND);
		three.transceive(Mts7ApduExchangesFactory.GET_APPLICATION_RELATED_DATA_COMMAND);
		three.transceive(Mts7ApduExchangesFactory.GET_NEXT_DATA_COMMAND);
		assertEquals(3, three.getExchanges().size());
		assertThrows(ReaderMts7Exception.class, () -> payloadsFactory.createCard(three));
	}
}
