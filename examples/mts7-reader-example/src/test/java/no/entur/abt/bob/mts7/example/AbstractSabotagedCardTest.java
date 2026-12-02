package no.entur.abt.bob.mts7.example;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;

import no.entur.abt.bob.mts7.core.pki.ParticipantPublicKeys;
import no.entur.abt.bob.mts7.test.emulator.EmulatedMts7CardIssuer;
import no.entur.abt.bob.mts7.test.reader.EmulatedMts7CardVerifier;

/**
 * For the tests of cards which sabotage the reading, or which are forged or cloned: an issuer whose key the verifier has, and a verifier which reads a
 * card in both of the ways which the library offers. On the backend, everything is read first and then verified. On the device, the card is verified while
 * it is read.
 * <p>
 * The cards are {@linkplain EmulatedMts7Card}s, which need no card reader, so the tests are run by the build. The README lists the cases.
 */

public abstract class AbstractSabotagedCardTest {

	protected static EmulatedMts7CardIssuer issuer;
	protected static ParticipantPublicKeys keys;

	// reads each card on the backend, where everything is read first and then verified, and on the device, where the card is verified while it is read
	protected static EmulatedMts7CardVerifier verifier;

	@BeforeAll
	public static void setUp() throws Exception {
		issuer = EmulatedMts7CardIssuer.ec(10, "10:1");

		// the key of the issuer, as from the participant metadata
		keys = ParticipantPublicKeys.newBuilder()
				.withParticipant(issuer.toParticipantMetadata())
				.build();

		verifier = new EmulatedMts7CardVerifier(keys);
	}

	@AfterAll
	public static void tearDown() {
		verifier.close();
	}
}
