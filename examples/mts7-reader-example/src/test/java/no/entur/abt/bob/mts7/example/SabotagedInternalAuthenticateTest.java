package no.entur.abt.bob.mts7.example;

import static no.entur.abt.bob.mts7.test.Mts7CardAssertions.assertThat;
import static no.entur.abt.bob.mts7.test.emulator.EmulatedMts7CardAssertions.assertThatRead;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.exception.UnexpectedCardResponseException;
import no.entur.abt.bob.mts7.core.exception.KeyPairInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.test.emulator.EmulatedMts7Card;

/**
 * What a card does when it is asked to sign the challenge of the reader (INTERNAL AUTHENTICATE): each of the known implementations, on a card which is
 * otherwise valid.
 */

public class SabotagedInternalAuthenticateTest extends AbstractSabotagedCardTest {

	@Test
	public void testSigning() throws Exception {
		// what a valid card does, and the default: it signs the challenge with its private key
		verifier.assertThatCard(() -> EmulatedMts7Card.newBuilder(issuer)
				.withInternalAuthenticate(authenticate -> authenticate.signing())
				.build()).isVerified();
	}

	@Test
	public void testRetried() throws Exception {
		// valid: the card asks for another Le, and signs when the reader asks again
		verifier.assertThatCard(() -> EmulatedMts7Card.newBuilder(issuer)
				.withInternalAuthenticate(authenticate -> authenticate.retried())
				.build()).isVerified();
	}

	@Test
	public void testCloned() throws Exception {
		// the certificate of a card, without its private key: the card signs with another one
		verifier.assertThatCard(() -> EmulatedMts7Card.newBuilder(issuer)
				.withInternalAuthenticate(authenticate -> authenticate.cloned())
				.build())
				.blamesTheCardWith(KeyPairInvalidCardMts7Exception.class);
	}

	@Test
	public void testReplayedOnTheBackend() throws Exception {
		// The card answers every challenge with the signature of the first one, as from someone who listened to the card being read. The first read is
		// of a card which signs what it is asked to.
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withInternalAuthenticate(authenticate -> authenticate.replayed())
				.build();

		assertThat(verifier.verifyOnBackend(card)).isVerified();
		assertThatRead(() -> verifier.verifyOnBackend(card))
				.blamesTheCardWith(KeyPairInvalidCardMts7Exception.class);
	}

	@Test
	public void testReplayedOnTheDevice() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withInternalAuthenticate(authenticate -> authenticate.replayed())
				.build();

		assertThat(verifier.verifyOnDevice(card)).isVerified();
		assertThatRead(() -> verifier.verifyOnDevice(card))
				.blamesTheCardWith(KeyPairInvalidCardMts7Exception.class);
	}

	@Test
	public void testEmpty() throws Exception {
		// success, but no signature
		verifier.assertThatCard(() -> EmulatedMts7Card.newBuilder(issuer)
				.withInternalAuthenticate(authenticate -> authenticate.empty())
				.build())
				.blamesTheCardWith(KeyPairInvalidCardMts7Exception.class);
	}

	@Test
	public void testWrongLength() throws Exception {
		// the card rejects every length
		verifier.assertThatCard(() -> EmulatedMts7Card.newBuilder(issuer)
				.withInternalAuthenticate(authenticate -> authenticate.wrongLength())
				.build())
				.blamesTheCardWith(UnexpectedCardResponseException.class);
	}

	@Test
	public void testWrongLe() throws Exception {
		// the card asks for another Le, and then rejects that length
		verifier.assertThatCard(() -> EmulatedMts7Card.newBuilder(issuer)
				.withInternalAuthenticate(authenticate -> authenticate.wrongLe())
				.build())
				.blamesTheCardWith(UnexpectedCardResponseException.class);
	}

	@Test
	public void testAlwaysWrongLe() throws Exception {
		// the card asks for another Le every time
		verifier.assertThatCard(() -> EmulatedMts7Card.newBuilder(issuer)
						.withInternalAuthenticate(authenticate -> authenticate.alwaysWrongLe())
						.build())
				.blamesTheCardWith(UnexpectedCardResponseException.class);
	}

	@Test
	public void testIncomplete() throws Exception {
		// the card says that there is more, but its signature never comes
		verifier.assertThatCard(() -> EmulatedMts7Card.newBuilder(issuer)
				.withInternalAuthenticate(authenticate -> authenticate.incomplete())
				.build())
				.blamesTheCardWith(UnexpectedCardResponseException.class);
	}

	@Test
	public void testIncompleteAskingForLe() throws Exception {
		// the card says that there is more, asks for another Le to GET RESPONSE, and then rejects that length
		verifier.assertThatCard(() -> EmulatedMts7Card.newBuilder(issuer)
						.withInternalAuthenticate(authenticate -> authenticate.incompleteAskingForLe())
						.build())
				.blamesTheCardWith(UnexpectedCardResponseException.class);
	}

	@Test
	public void testEndless() throws Exception {
		// nothing but that there is more, for as long as the reader asks
		verifier.assertThatCard(() -> EmulatedMts7Card.newBuilder(issuer)
				.withInternalAuthenticate(authenticate -> authenticate.endless())
				.build())
				.blamesTheCardWith(UnexpectedCardResponseException.class);
	}

	@Test
	public void testLost() throws Exception {
		verifier.assertThatCard(() -> EmulatedMts7Card.newBuilder(issuer)
				.withInternalAuthenticate(authenticate -> authenticate.lost())
				.build()).isLost();
	}
}
