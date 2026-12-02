package no.entur.abt.bob.mts7.example;

import static no.entur.abt.bob.mts7.emulator.assertions.EmulatedMts7CardAssertions.assertThat;
import static no.entur.abt.bob.mts7.emulator.assertions.EmulatedMts7CardAssertions.assertThatRead;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.exception.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.TrustChainInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.UnknownIssuerKeyInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7Card;

/**
 * A card which is not valid, and which stops responding when it is asked to sign. This is where the backend and the device differ: the device has verified
 * what it has read when the card stops responding, so the card is to blame for that, and what the reader got is suppressed. The backend verifies nothing of
 * a card which was not completely read.
 */

public class InvalidCardWhichStopsRespondingTest extends AbstractSabotagedCardTest {

	// a certificate which an impostor has signed
	private static EmulatedMts7Card forged() {
		return EmulatedMts7Card.newBuilder(issuer)
				.withSigner(issuer.impostor())
				.withInternalAuthenticate(authenticate -> authenticate.lost())
				.build();
	}

	@Test
	public void testForgedOnTheBackend() throws Exception {
		assertThatRead(() -> verifiers.verifyOnBackend(forged())).isLost();
	}

	@Test
	public void testForgedOnTheDevice() throws Exception {
		assertThatRead(() -> verifiers.verifyOnDevice(forged()))
				.blamesTheCardWith(TrustChainInvalidCardMts7Exception.class)
				.hasSuppressedLost();
	}

	// a certificate which names an issuer which the verifier has not heard of
	private static EmulatedMts7Card unknownIssuer() {
		return EmulatedMts7Card.newBuilder(issuer)
				.withIssuerId("12")
				.withInternalAuthenticate(authenticate -> authenticate.lost())
				.build();
	}

	@Test
	public void testUnknownIssuerOnTheBackend() throws Exception {
		assertThatRead(() -> verifiers.verifyOnBackend(unknownIssuer())).isLost();
	}

	@Test
	public void testUnknownIssuerOnTheDevice() throws Exception {
		assertThatRead(() -> verifiers.verifyOnDevice(unknownIssuer()))
				.blamesTheCardWith(UnknownIssuerKeyInvalidCardMts7Exception.class)
				.hasSuppressedLost();
	}

	// application-related data without an application identifier
	private static EmulatedMts7Card withoutApplicationIdentifier() {
		return EmulatedMts7Card.newBuilder(issuer)
				.withSelectApplication(select -> select.withoutApplicationIdentifier())
				.withInternalAuthenticate(authenticate -> authenticate.lost())
				.build();
	}

	@Test
	public void testWithoutApplicationIdentifierOnTheBackend() throws Exception {
		assertThatRead(() -> verifiers.verifyOnBackend(withoutApplicationIdentifier())).isLost();
	}

	@Test
	public void testWithoutApplicationIdentifierOnTheDevice() throws Exception {
		assertThatRead(() -> verifiers.verifyOnDevice(withoutApplicationIdentifier()))
				.blamesTheCardWith(InvalidCardMts7Exception.class)
				.hasSuppressedLost();
	}

	@Test
	public void testValidCardWhichStopsRespondingIsNotToBlame() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withInternalAuthenticate(authenticate -> authenticate.lost())
				.build();

		assertThat(card).isLostToAll(verifiers);
	}
}
