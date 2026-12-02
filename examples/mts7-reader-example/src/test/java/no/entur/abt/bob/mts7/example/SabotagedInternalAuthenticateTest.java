package no.entur.abt.bob.mts7.example;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.UnexpectedCardResponseException;
import no.entur.abt.bob.mts7.core.exception.KeyPairInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.test.emulator.EmulatedMts7Card;
import no.entur.abt.bob.mts7.test.emulator.EmulatedMts7CardAssertions;

/**
 * What a card does when it is asked to sign the challenge of the reader (INTERNAL AUTHENTICATE): each of the known implementations, on a card which is
 * otherwise valid.
 */

public class SabotagedInternalAuthenticateTest extends AbstractSabotagedCardTest {

	@Test
	public void testSigning() throws Exception {
		// what a valid card does, and the default: it signs the challenge with its private key
		assertVerified(() -> EmulatedMts7Card.newBuilder(issuer)
				.withInternalAuthenticate(authenticate -> authenticate.signing())
				.build());
	}

	@Test
	public void testRetried() throws Exception {
		// valid: the card asks for another Le, and signs when the reader asks again
		assertVerified(() -> EmulatedMts7Card.newBuilder(issuer)
				.withInternalAuthenticate(authenticate -> authenticate.retried())
				.build());
	}

	@Test
	public void testCloned() throws Exception {
		// the certificate of a card, without its private key: the card signs with another one
		assertInvalidCard(KeyPairInvalidCardMts7Exception.class, () -> EmulatedMts7Card.newBuilder(issuer)
				.withInternalAuthenticate(authenticate -> authenticate.cloned())
				.build());
	}

	@Test
	public void testReplayedOnTheBackend() throws Exception {
		// The card answers every challenge with the signature of the first one, as from someone who listened to the card being read. The first read is
		// of a card which signs what it is asked to.
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withInternalAuthenticate(authenticate -> authenticate.replayed())
				.build();

		assertVerified(readOnBackend(card));
		EmulatedMts7CardAssertions.assertThatRead(() -> readOnBackend(card))
				.blamesTheCardWith(KeyPairInvalidCardMts7Exception.class);
	}

	@Test
	public void testReplayedOnTheDevice() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withInternalAuthenticate(authenticate -> authenticate.replayed())
				.build();

		assertVerified(readOnDevice(card));
		EmulatedMts7CardAssertions.assertThatRead(() -> readOnDevice(card))
				.blamesTheCardWith(KeyPairInvalidCardMts7Exception.class);
	}

	@Test
	public void testEmpty() throws Exception {
		// success, but no signature
		assertInvalidCard(KeyPairInvalidCardMts7Exception.class, () -> EmulatedMts7Card.newBuilder(issuer)
				.withInternalAuthenticate(authenticate -> authenticate.empty())
				.build());
	}

	@Test
	public void testWrongLength() throws Exception {
		// the card rejects every length
		assertInvalidCard(UnexpectedCardResponseException.class, () -> EmulatedMts7Card.newBuilder(issuer)
				.withInternalAuthenticate(authenticate -> authenticate.wrongLength())
				.build());
	}

	@Test
	public void testWrongLe() throws Exception {
		// the card asks for another Le, and then rejects that length
		assertInvalidCard(UnexpectedCardResponseException.class, () -> EmulatedMts7Card.newBuilder(issuer)
				.withInternalAuthenticate(authenticate -> authenticate.wrongLe())
				.build());
	}

	@Test
	public void testAlwaysWrongLe() throws Exception {
		// the card asks for another Le every time
		assertInvalidCard(UnexpectedCardResponseException.class,
				() -> EmulatedMts7Card.newBuilder(issuer)
						.withInternalAuthenticate(authenticate -> authenticate.alwaysWrongLe())
						.build());
	}

	@Test
	public void testIncomplete() throws Exception {
		// the card says that there is more, but its signature never comes
		assertInvalidCard(UnexpectedCardResponseException.class, () -> EmulatedMts7Card.newBuilder(issuer)
				.withInternalAuthenticate(authenticate -> authenticate.incomplete())
				.build());
	}

	@Test
	public void testIncompleteAskingForLe() throws Exception {
		// the card says that there is more, asks for another Le to GET RESPONSE, and then rejects that length
		assertInvalidCard(UnexpectedCardResponseException.class,
				() -> EmulatedMts7Card.newBuilder(issuer)
						.withInternalAuthenticate(authenticate -> authenticate.incompleteAskingForLe())
						.build());
	}

	@Test
	public void testEndless() throws Exception {
		// nothing but that there is more, for as long as the reader asks
		assertInvalidCard(UnexpectedCardResponseException.class, () -> EmulatedMts7Card.newBuilder(issuer)
				.withInternalAuthenticate(authenticate -> authenticate.endless())
				.build());
	}

	@Test
	public void testLost() throws Exception {
		assertLost(() -> EmulatedMts7Card.newBuilder(issuer)
				.withInternalAuthenticate(authenticate -> authenticate.lost())
				.build());
	}
}
