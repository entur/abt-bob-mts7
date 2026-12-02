package no.entur.abt.bob.mts7.reader;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

import java.security.SecureRandom;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.Mts7Card;
import no.entur.abt.bob.mts7.core.pki.ParticipantPublicKeys;
import no.entur.abt.bob.mts7.test.emulator.CardCommandHandler;
import no.entur.abt.bob.mts7.test.emulator.Mts7CardResources;
import no.entur.abt.bob.mts7.test.emulator.EmulatedMts7Card;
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

public class EmulatedMts7CardSabotageTest extends AbstractExecutorTest {

	private static final String VERIFIED = "verified: key pair true, trust chain true";
	private static final String LOST = "IOException: Tag was lost";
	private static final String SUPPRESSED_LOST = " (suppressed " + LOST + ")";

	private static TestIssuer issuer;
	private static ParticipantPublicKeys keys;

	@BeforeAll
	public static void createIssuer() throws Exception {
		issuer = TestIssuer.ec(10, "10:1");
		keys = EmulatedMts7CardReader.keys(issuer);
	}

	/**
	 * What is wrong with the card itself: with its certificate, which is among its resources, or with how it signs, which is a handler.
	 */

	private enum Kind {
		VALID(null, VERIFIED),
		/** the certificate of a valid card, without its private key: only its signature shows it */
		CLONED(null, "KeyPairInvalidCardMts7Exception") {
			@Override
			void handlers(EmulatedMts7Card.Builder card, Mts7CardResources resources) {
				card.withInternalAuthenticate(new ClonedInternalAuthenticate(resources));
			}
		},
		FORGED("TrustChainInvalidCardMts7Exception") {
			@Override
			void resources(Mts7CardResources.Builder resources) {
				resources.withSigner(issuer.impostor());
			}
		},
		UNKNOWN_ISSUER("UnknownIssuerKeyInvalidCardMts7Exception") {
			@Override
			void resources(Mts7CardResources.Builder resources) {
				resources.withIssuerId("12");
			}
		},
		NOT_AS_SPECIFIED("NonCompliantIccKeyInvalidCardMts7Exception") {
			@Override
			void resources(Mts7CardResources.Builder resources) {
				resources.withCurve("P-384");
			}
		};

		/** what the certificate alone shows, or null if it is valid */
		private final String certificate;
		/** what happens when the card is read without sabotage */
		private final String outcome;

		Kind(String certificate) {
			this(certificate, certificate);
		}

		Kind(String certificate, String outcome) {
			this.certificate = certificate;
			this.outcome = outcome;
		}

		void resources(Mts7CardResources.Builder resources) {
		}

		void handlers(EmulatedMts7Card.Builder card, Mts7CardResources resources) {
		}
	}

	/**
	 * How the card sabotages the reading: with another handler than that of a valid card. A sabotage of the signing takes the place of how the card would
	 * have signed, so a cloned card which sabotages the signing does not show that it is cloned.
	 */

	private enum Sabotage {
		NONE,
		/** before the certificate was read */
		LOST_AT_APPLICATION_RELATED_DATA {
			@Override
			void handlers(EmulatedMts7Card.Builder card, Mts7CardResources resources) {
				card.withSelectApplication(new EmptySelectApplication()).withGetApplicationRelatedData(new LostGetApplicationRelatedData());
			}
		},
		LOST_IN_THE_MIDDLE_OF_THE_MTB {
			@Override
			void resources(Mts7CardResources.Builder resources) {
				// the MTB in parts of 50 bytes
				resources.withExtendedLength(false).withMaximumResponseLength(50);
			}

			@Override
			void handlers(EmulatedMts7Card.Builder card, Mts7CardResources resources) {
				card.withGetMobileTicketBundle(new LostInTheMiddleGetMobileTicketBundle(new ValidGetMobileTicketBundle(resources), 2));
			}
		},
		/** after the certificate was read */
		LOST_AT_SIGNATURE {
			@Override
			void handlers(EmulatedMts7Card.Builder card, Mts7CardResources resources) {
				card.withInternalAuthenticate(new LostInternalAuthenticate());
			}
		},
		INVALID_APPLICATION_RELATED_DATA_AND_LOST_AT_SIGNATURE {
			@Override
			void handlers(EmulatedMts7Card.Builder card, Mts7CardResources resources) {
				card.withSelectApplication(new WithoutApplicationIdentifierSelectApplication()).withInternalAuthenticate(new LostInternalAuthenticate());
			}
		},
		WRONG_LENGTH_TO_SIGNATURE {
			@Override
			void handlers(EmulatedMts7Card.Builder card, Mts7CardResources resources) {
				card.withInternalAuthenticate(new WrongLengthInternalAuthenticate());
			}
		},
		SIGNATURE_NEVER_COMES {
			@Override
			void handlers(EmulatedMts7Card.Builder card, Mts7CardResources resources) {
				card.withInternalAuthenticate(new IncompleteInternalAuthenticate());
			}
		},
		EMPTY_SIGNATURE {
			@Override
			void handlers(EmulatedMts7Card.Builder card, Mts7CardResources resources) {
				card.withInternalAuthenticate(new EmptyInternalAuthenticate());
			}
		};

		void resources(Mts7CardResources.Builder resources) {
		}

		void handlers(EmulatedMts7Card.Builder card, Mts7CardResources resources) {
		}
	}

	/**
	 * Build a card: first its resources, then its handlers, which the sabotage has the last word on.
	 */

	private static EmulatedMts7Card card(Kind kind, Sabotage sabotage) {
		Mts7CardResources.Builder resourcesBuilder = Mts7CardResources.newBuilder(issuer);
		kind.resources(resourcesBuilder);
		sabotage.resources(resourcesBuilder);
		Mts7CardResources resources = resourcesBuilder.build();

		EmulatedMts7Card.Builder card = EmulatedMts7Card.newBuilder(resources);
		kind.handlers(card, resources);
		sabotage.handlers(card, resources);
		return card.build();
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
		DefaultMts7Card card = new DefaultMts7Card(card(kind, sabotage));
		if (device) {
			return EmulatedMts7CardReader.readOnDevice(card, keys, new SecureRandom(), executor);
		}
		return EmulatedMts7CardReader.readOnBackend(card, keys, new SecureRandom());
	}

	@Test
	public void testEveryKindOfCardWithEverySabotage() throws Exception {
		for (Kind kind : Kind.values()) {
			for (Sabotage sabotage : Sabotage.values()) {
				for (boolean device : new boolean[] { false, true }) {
					String name = kind + " with " + sabotage + " on the " + (device ? "device" : "backend");

					Object result = read(kind, sabotage, device);
					String outcome = EmulatedMts7CardReader.describe(result);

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
		byte[] forgedMtb = Mts7CardResources.newBuilder(issuer).withSigner(issuer.impostor()).build().getMobileTicketBundle();

		// also when the card first rejects the length of the command: asking again with another length is not another read
		for (boolean retried : new boolean[] { false, true }) {
			for (boolean device : new boolean[] { false, true }) {
				Mts7CardResources resources = Mts7CardResources.newBuilder(issuer).build();
				CardCommandHandler first = new ValidGetMobileTicketBundle(resources);
				EmulatedMts7Card card = EmulatedMts7Card.newBuilder(resources)
						.withGetMobileTicketBundle(new ChangingGetMobileTicketBundle(retried ? new RetriedGetMobileTicketBundle(first) : first,
								new ValidGetMobileTicketBundle(resources, forgedMtb)))
						.build();

				for (int read = 1; read <= 2; read++) {
					Object result = device ? EmulatedMts7CardReader.readOnDevice(new DefaultMts7Card(card), keys, new SecureRandom(), executor)
							: EmulatedMts7CardReader.readOnBackend(new DefaultMts7Card(card), keys, new SecureRandom());

					// the forged certificate has another public key than the one which the card signs for, but the certificate is checked first
					assertEquals(read == 1 ? VERIFIED : "TrustChainInvalidCardMts7Exception", EmulatedMts7CardReader.describe(result),
							"read " + read + " on the " + (device ? "device" : "backend") + (retried ? ", retried" : ""));
				}
			}
		}
	}
}
