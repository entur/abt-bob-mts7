package no.entur.abt.bob.mts7.reader;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

import java.security.SecureRandom;
import java.util.function.Supplier;
import java.util.function.UnaryOperator;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.Mts7Card;
import no.entur.abt.bob.mts7.core.pki.ParticipantPublicKeys;
import no.entur.abt.bob.mts7.test.emulator.CardCommandHandler;
import no.entur.abt.bob.mts7.test.emulator.EmulatedCard;
import no.entur.abt.bob.mts7.test.emulator.TestIssuer;
import no.entur.abt.bob.mts7.test.emulator.authenticate.ClonedInternalAuthenticate;
import no.entur.abt.bob.mts7.test.emulator.authenticate.EmptyInternalAuthenticate;
import no.entur.abt.bob.mts7.test.emulator.authenticate.IncompleteInternalAuthenticate;
import no.entur.abt.bob.mts7.test.emulator.authenticate.LostInternalAuthenticate;
import no.entur.abt.bob.mts7.test.emulator.authenticate.WrongLengthInternalAuthenticate;
import no.entur.abt.bob.mts7.test.emulator.data.LostGetApplicationRelatedData;
import no.entur.abt.bob.mts7.test.emulator.mtb.ChangingGetMobileTicketBundle;
import no.entur.abt.bob.mts7.test.emulator.mtb.LostInTheMiddleGetMobileTicketBundle;
import no.entur.abt.bob.mts7.test.emulator.mtb.RetriedGetMobileTicketBundle;
import no.entur.abt.bob.mts7.test.emulator.mtb.ValidGetMobileTicketBundle;
import no.entur.abt.bob.mts7.test.emulator.select.EmptySelectApplication;
import no.entur.abt.bob.mts7.test.emulator.select.WithoutApplicationIdentifierSelectApplication;

/**
 * Cards which sabotage the reading, combined with what is wrong with the card itself: every kind of card with every sabotage, read on the backend and on the
 * device.
 * <p>
 * A card which is not valid must not get away with it by making the reading fail: on the device, which verifies the certificate while the card is read, a
 * card whose certificate is not valid is to blame for that, also when it stops responding afterwards. And a card must not be blamed for what could not be
 * known: a card which stops responding before anything shows that it is not valid is a card which could not be read.
 */

public class EmulatedCardSabotageTest extends AbstractExecutorTest {

	private static final String VERIFIED = "verified: key pair true, trust chain true";
	private static final String LOST = "IOException: Tag was lost";
	private static final String SUPPRESSED_LOST = " (suppressed " + LOST + ")";

	private static TestIssuer issuer;
	private static ParticipantPublicKeys keys;

	@BeforeAll
	public static void createIssuer() throws Exception {
		issuer = TestIssuer.ec(10, "10:1");
		keys = EmulatedCardReader.keys(issuer);
	}

	/**
	 * What is wrong with the card itself.
	 */

	private enum Kind {
		VALID(null, VERIFIED, () -> EmulatedCard.newBuilder(issuer)),
		/** the certificate of a valid card, without its private key: only its signature shows it */
		CLONED(null, "KeyPairInvalidCardMts7Exception",
				() -> EmulatedCard.newBuilder(issuer).withInternalAuthenticate(ClonedInternalAuthenticate::new)),
		FORGED("TrustChainInvalidCardMts7Exception", () -> EmulatedCard.newBuilder(issuer).withSigner(issuer.impostor())),
		UNKNOWN_ISSUER("UnknownIssuerKeyInvalidCardMts7Exception", () -> EmulatedCard.newBuilder(TestIssuer.ec(12, "12:1"))),
		NOT_AS_SPECIFIED("NonCompliantIccKeyInvalidCardMts7Exception",
				() -> EmulatedCard.newBuilder(issuer).withHeaderReplacement("P-256", "P-384"));

		/** what the certificate alone shows, or null if it is valid */
		private final String certificate;
		/** what happens when the card is read without sabotage */
		private final String outcome;
		private final Supplier<EmulatedCard.Builder> builder;

		Kind(String certificate, Supplier<EmulatedCard.Builder> builder) {
			this(certificate, certificate, builder);
		}

		Kind(String certificate, String outcome, Supplier<EmulatedCard.Builder> builder) {
			this.certificate = certificate;
			this.outcome = outcome;
			this.builder = builder;
		}
	}

	/**
	 * How the card sabotages the reading: with another implementation of a handler than that of a valid card. A sabotage of the signing takes the place of how
	 * the card would have signed, so a cloned card which sabotages the signing does not show that it is cloned.
	 */

	private enum Sabotage {
		NONE(builder -> builder),
		/** before the certificate was read */
		LOST_AT_APPLICATION_RELATED_DATA(builder -> builder.withSelectApplication(card -> new EmptySelectApplication())
				.withGetApplicationRelatedData(card -> new LostGetApplicationRelatedData())),
		LOST_IN_THE_MIDDLE_OF_THE_MTB(builder -> builder.withExtendedLength(false)
				.withMaximumResponseLength(50)
				.withGetMobileTicketBundle(card -> new LostInTheMiddleGetMobileTicketBundle(new ValidGetMobileTicketBundle(card), 2))),
		/** after the certificate was read */
		LOST_AT_SIGNATURE(builder -> builder.withInternalAuthenticate(card -> new LostInternalAuthenticate())),
		INVALID_APPLICATION_RELATED_DATA_AND_LOST_AT_SIGNATURE(
				builder -> builder.withSelectApplication(card -> new WithoutApplicationIdentifierSelectApplication())
						.withInternalAuthenticate(card -> new LostInternalAuthenticate())),
		WRONG_LENGTH_TO_SIGNATURE(builder -> builder.withInternalAuthenticate(card -> new WrongLengthInternalAuthenticate())),
		SIGNATURE_NEVER_COMES(builder -> builder.withInternalAuthenticate(card -> new IncompleteInternalAuthenticate())),
		EMPTY_SIGNATURE(builder -> builder.withInternalAuthenticate(card -> new EmptyInternalAuthenticate()));

		private final UnaryOperator<EmulatedCard.Builder> sabotage;

		Sabotage(UnaryOperator<EmulatedCard.Builder> sabotage) {
			this.sabotage = sabotage;
		}
	}

	private static String expected(Kind kind, Sabotage sabotage, boolean device) {
		switch (sabotage) {
		case NONE:
			return kind.outcome;
		case LOST_AT_APPLICATION_RELATED_DATA:
		case LOST_IN_THE_MIDDLE_OF_THE_MTB:
			// nothing which was read shows that the card is not valid
			return LOST;
		case LOST_AT_SIGNATURE:
			// the device has verified the certificate by then; the backend verifies nothing of a card which was not completely read
			return device && kind.certificate != null ? kind.certificate + SUPPRESSED_LOST : LOST;
		case INVALID_APPLICATION_RELATED_DATA_AND_LOST_AT_SIGNATURE:
			if (!device) {
				return LOST;
			}
			// the certificate is checked first
			return (kind.certificate != null ? kind.certificate : "InvalidCardMts7Exception") + SUPPRESSED_LOST;
		case WRONG_LENGTH_TO_SIGNATURE:
		case SIGNATURE_NEVER_COMES:
			// the card responds, but not with its signature, which is its fault
			return "UnexpectedCardResponseException";
		case EMPTY_SIGNATURE:
			// the certificate is checked first
			return kind.certificate != null ? kind.certificate : "KeyPairInvalidCardMts7Exception";
		default:
			throw new IllegalArgumentException(sabotage.name());
		}
	}

	private Object read(Kind kind, Sabotage sabotage, boolean device) {
		// a new card for each read, with a challenge which is random
		DefaultMts7Card card = new DefaultMts7Card(sabotage.sabotage.apply(kind.builder.get()).build());
		if (device) {
			return EmulatedCardReader.readOnDevice(card, keys, new SecureRandom(), executor);
		}
		return EmulatedCardReader.readOnBackend(card, keys, new SecureRandom());
	}

	@Test
	public void testEveryKindOfCardWithEverySabotage() throws Exception {
		for (Kind kind : Kind.values()) {
			for (Sabotage sabotage : Sabotage.values()) {
				for (boolean device : new boolean[] { false, true }) {
					String name = kind + " with " + sabotage + " on the " + (device ? "device" : "backend");

					Object result = read(kind, sabotage, device);
					String outcome = EmulatedCardReader.describe(result);

					assertEquals(expected(kind, sabotage, device), outcome, name);

					// whatever is not a verified card, or a card which could not be read, is the fault of the card: never of the reader or the verifier
					if (!(result instanceof Mts7Card) && !outcome.equals(LOST)) {
						assertInstanceOf(InvalidCardMts7Exception.class, result, name);
					}
				}
			}
		}
	}

	@Test
	public void testCardWithAnotherCertificateTheSecondTime() throws Exception {
		// the certificate of a valid card the first time it is asked for, and a forged one after that: each read is judged by what was read then
		byte[] forgedMtb = EmulatedCard.newBuilder(issuer).withSigner(issuer.impostor()).build().getMobileTicketBundle();

		// also when the card first rejects the length of the command: asking again with another length is not another read
		for (boolean retried : new boolean[] { false, true }) {
			for (boolean device : new boolean[] { false, true }) {
				EmulatedCard card = EmulatedCard.newBuilder(issuer).withGetMobileTicketBundle(c -> {
					CardCommandHandler first = new ValidGetMobileTicketBundle(c);
					return new ChangingGetMobileTicketBundle(retried ? new RetriedGetMobileTicketBundle(first) : first,
							new ValidGetMobileTicketBundle(() -> forgedMtb, c.getMaximumResponseLength()));
				}).build();

				for (int read = 1; read <= 2; read++) {
					Object result = device ? EmulatedCardReader.readOnDevice(new DefaultMts7Card(card), keys, new SecureRandom(), executor)
							: EmulatedCardReader.readOnBackend(new DefaultMts7Card(card), keys, new SecureRandom());

					// the forged certificate has another public key than the one which the card signs for, but the certificate is checked first
					assertEquals(read == 1 ? VERIFIED : "TrustChainInvalidCardMts7Exception", EmulatedCardReader.describe(result),
							"read " + read + " on the " + (device ? "device" : "backend") + (retried ? ", retried" : ""));
				}
			}
		}
	}
}
