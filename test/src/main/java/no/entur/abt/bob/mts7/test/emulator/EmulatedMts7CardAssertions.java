package no.entur.abt.bob.mts7.test.emulator;

import java.util.function.Supplier;

import org.assertj.core.api.Assertions;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;

/**
 * Where the assertions for tests which read an {@linkplain EmulatedMts7Card} start: on the card itself, after it was read, and on how reading it went.
 *
 * <pre>
 * assertThatRead(() -&gt; factory.create(card.read())).blamesTheCardWith(TrustChainInvalidCardMts7Exception.class);
 *
 * assertThat(card).hasStoppedTheReader();
 * </pre>
 *
 * That a card is verified is not among them: what a verifier returns is not known here.
 */

public final class EmulatedMts7CardAssertions {

	/**
	 * @param card the card, after it was read
	 * @return assertions on what the card got and returned
	 */

	public static EmulatedMts7CardAssert assertThat(EmulatedMts7Card card) {
		return new EmulatedMts7CardAssert(card);
	}

	/**
	 * Read and verify a card, here and now, for assertions on what was thrown.
	 *
	 * @param read reads and verifies the card
	 * @return assertions on how it went
	 */

	public static Mts7CardReadAssert assertThatRead(ThrowingCallable read) {
		return new Mts7CardReadAssert(Assertions.catchThrowable(read));
	}

	/**
	 * Read and verify a card in both of the ways which the library offers, for assertions on how it went.
	 *
	 * @param card      creates the card, as a card is read once
	 * @param onBackend reads everything of a card, then verifies it
	 * @param onDevice  verifies a card while it is read
	 * @return the assertions
	 */

	public static ReadBothWaysAssert assertThatCard(Supplier<EmulatedMts7Card> card, Mts7CardVerification onBackend, Mts7CardVerification onDevice) {
		return new ReadBothWaysAssert(card, onBackend, onDevice);
	}

	private EmulatedMts7CardAssertions() {
	}
}
