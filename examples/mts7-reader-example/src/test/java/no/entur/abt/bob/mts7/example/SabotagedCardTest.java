package no.entur.abt.bob.mts7.example;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.security.SecureRandom;
import java.util.Collections;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.UnaryOperator;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import no.entur.abt.bob.api.pm.model.MtbJwkPublic;
import no.entur.abt.bob.api.pm.model.ParticipantMetadata;
import no.entur.abt.bob.mts7.api.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.Mts7ApduPayloads;
import no.entur.abt.bob.mts7.core.Mts7ApduPayloadsFactory;
import no.entur.abt.bob.mts7.core.Mts7Card;
import no.entur.abt.bob.mts7.core.VerifyMts7CardFactory;
import no.entur.abt.bob.mts7.core.pki.ParticipantPublicKeys;
import no.entur.abt.bob.mts7.reader.InFlightMts7Card;
import no.entur.abt.bob.mts7.reader.InFlightMts7CardFactory;
import no.entur.abt.bob.mts7.reader.processor.VerifyTrustChainMts7ProcessorFactory;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;
import no.entur.abt.bob.mts7.simple.reader.Mts7ApduExchangesFactory;
import no.entur.abt.bob.mts7.simple.reader.Mts7Exchange;
import no.entur.abt.bob.mts7.test.emulator.EmulatedCard;
import no.entur.abt.bob.mts7.test.emulator.TestIssuer;
import no.entur.abt.bob.mts7.test.emulator.authenticate.AlwaysWrongLeInternalAuthenticate;
import no.entur.abt.bob.mts7.test.emulator.authenticate.ClonedInternalAuthenticate;
import no.entur.abt.bob.mts7.test.emulator.authenticate.EmptyInternalAuthenticate;
import no.entur.abt.bob.mts7.test.emulator.authenticate.EndlessInternalAuthenticate;
import no.entur.abt.bob.mts7.test.emulator.authenticate.IncompleteAskingForLeInternalAuthenticate;
import no.entur.abt.bob.mts7.test.emulator.authenticate.IncompleteInternalAuthenticate;
import no.entur.abt.bob.mts7.test.emulator.authenticate.LostInternalAuthenticate;
import no.entur.abt.bob.mts7.test.emulator.authenticate.ReplayedInternalAuthenticate;
import no.entur.abt.bob.mts7.test.emulator.authenticate.RetriedInternalAuthenticate;
import no.entur.abt.bob.mts7.test.emulator.authenticate.SigningInternalAuthenticate;
import no.entur.abt.bob.mts7.test.emulator.authenticate.WrongLeInternalAuthenticate;
import no.entur.abt.bob.mts7.test.emulator.authenticate.WrongLengthInternalAuthenticate;
import no.entur.abt.bob.mts7.test.emulator.data.EndlessGetApplicationRelatedData;
import no.entur.abt.bob.mts7.test.emulator.data.IncompleteGetApplicationRelatedData;
import no.entur.abt.bob.mts7.test.emulator.data.LostGetApplicationRelatedData;
import no.entur.abt.bob.mts7.test.emulator.data.WrongLengthGetApplicationRelatedData;
import no.entur.abt.bob.mts7.test.emulator.mtb.ChangingGetMobileTicketBundle;
import no.entur.abt.bob.mts7.test.emulator.mtb.EndlessGetMobileTicketBundle;
import no.entur.abt.bob.mts7.test.emulator.mtb.IncompleteGetMobileTicketBundle;
import no.entur.abt.bob.mts7.test.emulator.mtb.LostGetMobileTicketBundle;
import no.entur.abt.bob.mts7.test.emulator.mtb.LostInTheMiddleGetMobileTicketBundle;
import no.entur.abt.bob.mts7.test.emulator.mtb.NullGetMobileTicketBundle;
import no.entur.abt.bob.mts7.test.emulator.mtb.RetriedGetMobileTicketBundle;
import no.entur.abt.bob.mts7.test.emulator.mtb.ValidGetMobileTicketBundle;
import no.entur.abt.bob.mts7.test.emulator.mtb.WrongLeGetMobileTicketBundle;
import no.entur.abt.bob.mts7.test.emulator.mtb.WrongLengthGetMobileTicketBundle;
import no.entur.abt.bob.mts7.test.emulator.select.EmptySelectApplication;
import no.entur.abt.bob.mts7.test.emulator.select.EndlessSelectApplication;
import no.entur.abt.bob.mts7.test.emulator.select.IncompleteSelectApplication;
import no.entur.abt.bob.mts7.test.emulator.select.LostSelectApplication;
import no.entur.abt.bob.mts7.test.emulator.select.MalformedSelectApplication;
import no.entur.abt.bob.mts7.test.emulator.select.WithoutApplicationIdentifierSelectApplication;
import no.entur.abt.bob.mts7.test.emulator.select.WrongLeSelectApplication;
import no.entur.abt.bob.mts7.utils.ByteArrayHexStringConverter;

/**
 * Every sabotage of the emulated card, one at a time, on a card which is otherwise valid: what happens when it is read on the backend, where everything is
 * read first and then verified, and on the device, where the card is verified while it is read. Also every way in which the certificate of the card can be
 * wrong.
 * <p>
 * The card is an {@linkplain EmulatedCard}, which needs no card reader, so the test is run by the build. The README lists the cases.
 */

public class SabotagedCardTest {

	private static final String VERIFIED = "verified";
	private static final String LOST = "IOException: Tag was lost";

	// for a read: the reader gives up after 256 GET RESPONSE commands
	private static final int MAXIMUM_COMMANDS = 300;

	private static TestIssuer issuer;
	private static ParticipantPublicKeys keys;
	private static ExecutorService executor;

	@BeforeAll
	public static void setUp() throws Exception {
		issuer = TestIssuer.ec(10, "10:1");

		// the key of the issuer, as from the participant metadata
		MtbJwkPublic key = new MtbJwkPublic().kty(issuer.getKty()).kid(issuer.getKeyId()).crv(issuer.getCrv()).x(issuer.getX()).y(issuer.getY());
		ParticipantMetadata participant = new ParticipantMetadata().pid(issuer.getIssuerId())
				.organisationName("Test issuer")
				.mtbPublicKeys(Collections.singletonList(key));
		keys = ParticipantPublicKeys.newBuilder().withParticipant(participant).build();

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

	private static class Case {
		private final String name;
		private final UnaryOperator<EmulatedCard.Builder> card;
		private final String backend;
		private final String device;
		// which read of the same card the outcome is of
		private int read = 1;

		Case(String name, UnaryOperator<EmulatedCard.Builder> card, String backend, String device) {
			this.name = name;
			this.card = card;
			this.backend = backend;
			this.device = device;
		}

		Case secondRead() {
			this.read = 2;
			return this;
		}
	}

	private static Case both(String name, UnaryOperator<EmulatedCard.Builder> card, String outcome) {
		return new Case(name, card, outcome, outcome);
	}

	private static final String INVALID = "InvalidCardMts7Exception";
	private static final String UNEXPECTED_RESPONSE = "UnexpectedCardResponseException";
	private static final String UNABLE_TO_SELECT = "UnableToSelectApplicationException";
	private static final String KEY_PAIR = "KeyPairInvalidCardMts7Exception";
	private static final String TRUST_CHAIN = "TrustChainInvalidCardMts7Exception";
	private static final String UNKNOWN_ISSUER_KEY = "UnknownIssuerKeyInvalidCardMts7Exception";
	private static final String NON_COMPLIANT_KEY = "NonCompliantIccKeyInvalidCardMts7Exception";

	@Test
	public void testValidCard() throws Exception {
		assertCases(both("valid", card -> card, VERIFIED));
	}

	@Test
	public void testSelectApplication() throws Exception {
		assertCases(
				// valid: without the application-related data, which the reader then asks for
				both("EmptySelectApplication", card -> card.withSelectApplication(c -> new EmptySelectApplication()), VERIFIED),
				// made up for by the application-related data which the card returns when asked
				both("MalformedSelectApplication",
						card -> card
								.withSelectApplication(c -> new MalformedSelectApplication(new byte[] { 0x64, 0x00, (byte) 0x80, (byte) 0x90, 0x00 })),
						VERIFIED),
				both("IncompleteSelectApplication", card -> card.withSelectApplication(c -> new IncompleteSelectApplication()), VERIFIED),
				both("WithoutApplicationIdentifierSelectApplication",
						card -> card.withSelectApplication(c -> new WithoutApplicationIdentifierSelectApplication()), INVALID),
				both("WrongLeSelectApplication", card -> card.withSelectApplication(c -> new WrongLeSelectApplication()), UNABLE_TO_SELECT),
				both("EndlessSelectApplication", card -> card.withSelectApplication(c -> new EndlessSelectApplication()), UNABLE_TO_SELECT),
				both("LostSelectApplication", card -> card.withSelectApplication(c -> new LostSelectApplication()), LOST));
	}

	@Test
	public void testGetApplicationRelatedData() throws Exception {
		// the reader only asks a card which did not return the application-related data when the application was selected
		assertCases(
				both("WrongLengthGetApplicationRelatedData",
						card -> card.withSelectApplication(c -> new EmptySelectApplication())
								.withGetApplicationRelatedData(c -> new WrongLengthGetApplicationRelatedData()),
						UNEXPECTED_RESPONSE),
				both("IncompleteGetApplicationRelatedData",
						card -> card.withSelectApplication(c -> new EmptySelectApplication())
								.withGetApplicationRelatedData(c -> new IncompleteGetApplicationRelatedData()),
						UNEXPECTED_RESPONSE),
				both("EndlessGetApplicationRelatedData", card -> card.withSelectApplication(c -> new EmptySelectApplication())
						.withGetApplicationRelatedData(c -> new EndlessGetApplicationRelatedData()), UNEXPECTED_RESPONSE),
				both("LostGetApplicationRelatedData", card -> card.withSelectApplication(c -> new EmptySelectApplication())
						.withGetApplicationRelatedData(c -> new LostGetApplicationRelatedData()), LOST));
	}

	@Test
	public void testGetMobileTicketBundle() throws Exception {
		byte[] forged = EmulatedCard.newBuilder(issuer).withSigner(issuer.impostor()).build().getMobileTicketBundle();

		assertCases(
				// valid: the reader asks again with another length
				both("RetriedGetMobileTicketBundle",
						card -> card.withGetMobileTicketBundle(c -> new RetriedGetMobileTicketBundle(new ValidGetMobileTicketBundle(c))), VERIFIED),
				both("NullGetMobileTicketBundle", card -> card.withGetMobileTicketBundle(c -> new NullGetMobileTicketBundle()), INVALID),
				both("WrongLengthGetMobileTicketBundle", card -> card.withGetMobileTicketBundle(c -> new WrongLengthGetMobileTicketBundle()),
						UNEXPECTED_RESPONSE),
				both("WrongLeGetMobileTicketBundle", card -> card.withGetMobileTicketBundle(c -> new WrongLeGetMobileTicketBundle()),
						UNEXPECTED_RESPONSE),
				both("IncompleteGetMobileTicketBundle",
						card -> card.withGetMobileTicketBundle(c -> new IncompleteGetMobileTicketBundle(c.getMobileTicketBundle(), 100)),
						UNEXPECTED_RESPONSE),
				both("EndlessGetMobileTicketBundle", card -> card.withGetMobileTicketBundle(c -> new EndlessGetMobileTicketBundle()),
						UNEXPECTED_RESPONSE),
				both("LostGetMobileTicketBundle", card -> card.withGetMobileTicketBundle(c -> new LostGetMobileTicketBundle()), LOST),
				// a card without extended length, which returns its MTB in parts of 50 bytes
				both("LostInTheMiddleGetMobileTicketBundle",
						card -> card.withExtendedLength(false)
								.withMaximumResponseLength(50)
								.withGetMobileTicketBundle(c -> new LostInTheMiddleGetMobileTicketBundle(new ValidGetMobileTicketBundle(c), 2)),
						LOST),
				// a forged certificate the second time the card is read
				both("ChangingGetMobileTicketBundle",
						card -> card.withGetMobileTicketBundle(c -> new ChangingGetMobileTicketBundle(new ValidGetMobileTicketBundle(c),
								new ValidGetMobileTicketBundle(() -> forged, c.getMaximumResponseLength()))),
						VERIFIED),
				both("ChangingGetMobileTicketBundle, second read",
						card -> card.withGetMobileTicketBundle(c -> new ChangingGetMobileTicketBundle(new ValidGetMobileTicketBundle(c),
								new ValidGetMobileTicketBundle(() -> forged, c.getMaximumResponseLength()))),
						TRUST_CHAIN).secondRead());
	}

	@Test
	public void testInternalAuthenticate() throws Exception {
		assertCases(
				// valid: the reader asks again with another length
				both("RetriedInternalAuthenticate",
						card -> card.withInternalAuthenticate(c -> new RetriedInternalAuthenticate(new SigningInternalAuthenticate(c))), VERIFIED),
				both("ClonedInternalAuthenticate", card -> card.withInternalAuthenticate(ClonedInternalAuthenticate::new), KEY_PAIR),
				// the first read is of a card which signs what it is asked to
				both("ReplayedInternalAuthenticate", card -> card.withInternalAuthenticate(ReplayedInternalAuthenticate::new), VERIFIED),
				both("ReplayedInternalAuthenticate, second read", card -> card.withInternalAuthenticate(ReplayedInternalAuthenticate::new), KEY_PAIR)
						.secondRead(),
				both("EmptyInternalAuthenticate", card -> card.withInternalAuthenticate(c -> new EmptyInternalAuthenticate()), KEY_PAIR),
				both("WrongLengthInternalAuthenticate", card -> card.withInternalAuthenticate(c -> new WrongLengthInternalAuthenticate()),
						UNEXPECTED_RESPONSE),
				both("WrongLeInternalAuthenticate", card -> card.withInternalAuthenticate(c -> new WrongLeInternalAuthenticate()), UNEXPECTED_RESPONSE),
				both("AlwaysWrongLeInternalAuthenticate", card -> card.withInternalAuthenticate(c -> new AlwaysWrongLeInternalAuthenticate()),
						UNEXPECTED_RESPONSE),
				both("IncompleteInternalAuthenticate", card -> card.withInternalAuthenticate(c -> new IncompleteInternalAuthenticate()),
						UNEXPECTED_RESPONSE),
				both("IncompleteAskingForLeInternalAuthenticate",
						card -> card.withInternalAuthenticate(c -> new IncompleteAskingForLeInternalAuthenticate()), UNEXPECTED_RESPONSE),
				both("EndlessInternalAuthenticate", card -> card.withInternalAuthenticate(c -> new EndlessInternalAuthenticate()),
						UNEXPECTED_RESPONSE),
				both("LostInternalAuthenticate", card -> card.withInternalAuthenticate(c -> new LostInternalAuthenticate()), LOST));
	}

	@Test
	public void testCertificate() throws Exception {
		// what is wrong with the certificate of the card, which answers every command as a valid card does
		assertCases(
				// forged: not signed by the issuer which it names
				both("signed by an impostor", card -> card.withSigner(issuer.impostor()), TRUST_CHAIN),
				both("changed after it was signed", card -> card.withMtb(mtb -> {
					// the last byte is of the issuer signature
					byte[] changed = mtb.clone();
					changed[changed.length - 1] ^= 0x01;
					return changed;
				}), TRUST_CHAIN),
				// valid CBOR, but an element is encoded with a longer length than needed, so what the issuer signed cannot be reproduced
				both("element with a longer length encoding", card -> card.withMtb(SabotagedCardTest::longerLengthEncoding),
						"UnsupportedElementEncodingMts7Exception"),
				// the major version (v) is next to the Issuer Signed Ticket Bundle (p) in the MTB Container, so the issuer signature does not protect
				// it: it can be changed, or left out, in the certificate of a valid card
				both("another major version", card -> card.withMtb(mtb -> replaceStart(mtb, "A26176426131", "A26176426132")), INVALID),
				both("without a major version", card -> card.withMtb(mtb -> replaceStart(mtb, "A26176426131", "A1")), INVALID),
				// from an issuer, or with a key, which the verifier has not heard of, while it has keys
				both("unknown key id", card -> card.withHeader(header -> header.setKid("10:2")), UNKNOWN_ISSUER_KEY),
				both("unknown issuer", card -> card.withHeader(header -> header.setIid("12")), UNKNOWN_ISSUER_KEY),
				// signed by the issuer, but not as in the specification
				both("alg which MTS1 does not have", card -> card.withHeaderReplacement("ES256", "HS256"), INVALID),
				both("issuer id which is not a number", card -> card.withHeaderReplacement("ciidb10", "ciidb1x"), INVALID),
				both("curve which MTS7 does not have", card -> card.withHeaderReplacement("P-256", "P-384"), NON_COMPLIANT_KEY),
				both("key type which MTS7 does not have", card -> card.withHeaderReplacement("cktybEC", "cktybXX"), NON_COMPLIANT_KEY));
	}

	@Test
	public void testCardWhichIsNotValidAndStopsResponding() throws Exception {
		// The device has verified the certificate when the card stops responding, so the card is to blame for its certificate, and what the reader got
		// is suppressed. The backend verifies nothing of a card which was not completely read.
		String suppressed = ", suppressed " + LOST;

		assertCases(
				new Case("forged, and lost at the signature",
						card -> card.withSigner(issuer.impostor()).withInternalAuthenticate(c -> new LostInternalAuthenticate()), LOST,
						TRUST_CHAIN + suppressed),
				new Case("unknown issuer, and lost at the signature",
						card -> card.withHeader(header -> header.setIid("12")).withInternalAuthenticate(c -> new LostInternalAuthenticate()), LOST,
						UNKNOWN_ISSUER_KEY + suppressed),
				new Case("without application identifier, and lost at the signature",
						card -> card.withSelectApplication(c -> new WithoutApplicationIdentifierSelectApplication())
								.withInternalAuthenticate(c -> new LostInternalAuthenticate()),
						LOST, INVALID + suppressed));
	}

	// The Ticket Bundle element, a byte string of one byte (41 A0), with its length in a byte of its own (58 01 A0): the same content, and valid CBOR.
	// The byte string which holds the elements (p) is then one byte longer.
	private static byte[] longerLengthEncoding(byte[] mtb) {
		String hex = ByteArrayHexStringConverter.toHexString(mtb).toUpperCase();
		int element = hex.indexOf("41A05840");
		// after the major version, and the name of p (61 70): the length of p, in one byte (58) or two (59)
		int p = "A261764261316170".length();
		if (element == -1 || !hex.startsWith("A261764261316170")) {
			throw new IllegalArgumentException(hex);
		}
		hex = hex.substring(0, element) + "5801A0" + hex.substring(element + 4);

		int digits = hex.startsWith("59", p) ? 4 : 2;
		int length = Integer.parseInt(hex.substring(p + 2, p + 2 + digits), 16) + 1;
		hex = hex.substring(0, p + 2) + String.format("%0" + digits + "X", length) + hex.substring(p + 2 + digits);

		return ByteArrayHexStringConverter.hexStringToByteArray(hex);
	}

	// the start of the MTB Container: a map with the major version (v) first
	private static byte[] replaceStart(byte[] mtb, String start, String replacement) {
		String hex = ByteArrayHexStringConverter.toHexString(mtb).toUpperCase();
		if (!hex.startsWith(start)) {
			throw new IllegalArgumentException(hex);
		}
		return ByteArrayHexStringConverter.hexStringToByteArray(replacement + hex.substring(start.length()));
	}

	private static void assertCases(Case... cases) {
		for (Case c : cases) {
			for (boolean device : new boolean[] { false, true }) {
				String name = c.name + " on the " + (device ? "device" : "backend");

				// a new card for each way of reading it, with a challenge which is random
				EmulatedCard card = c.card.apply(EmulatedCard.newBuilder(issuer)).build();
				Object result = null;
				for (int read = 1; read <= c.read; read++) {
					result = device ? readOnDevice(card) : readOnBackend(card);
				}
				String outcome = describe(result);

				// whatever the card answers, the reader stops asking
				assertTrue(card.getCommands().size() <= MAXIMUM_COMMANDS * c.read, name + ": " + card.getCommands().size() + " commands");

				assertEquals(device ? c.device : c.backend, outcome, name);

				// whatever is not a verified card, or a card which could not be read, is the fault of the card: never of the reader or the verifier
				if (!(result instanceof Mts7Card) && !outcome.equals(LOST)) {
					assertInstanceOf(InvalidCardMts7Exception.class, result, name);
				}
			}
		}
	}

	private static Object readOnBackend(EmulatedCard card) {
		try {
			Mts7ApduExchanges exchanges = new Mts7ApduExchangesFactory(new SecureRandom()).createCard(new CardExchange(card), null);
			Mts7ApduPayloads payloads = new Mts7ApduPayloadsFactory().createCard(exchanges);

			return new VerifyMts7CardFactory(keys).create(payloads);
		} catch (Exception e) {
			return e;
		}
	}

	private static Object readOnDevice(EmulatedCard card) {
		try {
			InFlightMts7CardFactory factory = new InFlightMts7CardFactory(new VerifyTrustChainMts7ProcessorFactory(keys, executor), new SecureRandom());
			InFlightMts7Card inFlight = factory.create(new CardExchange(card), null);
			try {
				return inFlight.getMts7Card(5000);
			} finally {
				inFlight.close();
			}
		} catch (ExecutionException e) {
			return e.getCause();
		} catch (Exception e) {
			return e;
		}
	}

	private static String describe(Object result) {
		if (result instanceof Mts7Card) {
			Mts7Card card = (Mts7Card) result;
			return card.isVerifiedPrivateKeyPresent() && card.isVerifiedTrustChain() ? VERIFIED : "not verified";
		}
		Throwable e = (Throwable) result;
		StringBuilder builder = new StringBuilder(name(e));
		for (Throwable suppressed : e.getSuppressed()) {
			builder.append(", suppressed ").append(name(suppressed));
		}
		return builder.toString();
	}

	private static String name(Throwable e) {
		if (e.getClass() == IOException.class) {
			return "IOException: " + e.getMessage();
		}
		return e.getClass().getSimpleName();
	}

	private static class CardExchange implements Mts7Exchange {

		private final EmulatedCard card;

		CardExchange(EmulatedCard card) {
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
