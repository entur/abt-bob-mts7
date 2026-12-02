package no.entur.abt.bob.mts7.test.emulator;

import static no.entur.abt.bob.mts7.test.emulator.EmulatedMts7CardAssertions.assertThat;
import static no.entur.abt.bob.mts7.test.emulator.EmulatedMts7CardAssertions.assertThatRead;

import java.util.function.Supplier;

import org.assertj.core.api.AbstractAssert;

import no.entur.abt.bob.mts7.api.Mts7Card;
import no.entur.abt.bob.mts7.api.exception.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.test.Mts7CardAssertions;

/**
 * Assertions on a card which is read and verified in both of the ways which the library offers: on the backend, and on the device. A card is read once, so
 * the subject creates the card for each way. Each time, the reader must stop asking, whatever the card answers.
 * <p>
 * The test gives the two ways of reading, as they need the verifiers of core and reader.
 */

public class ReadBothWaysAssert extends AbstractAssert<ReadBothWaysAssert, Supplier<EmulatedMts7Card>> {

	private final Mts7CardVerification onBackend;
	private final Mts7CardVerification onDevice;

	/**
	 * @param card      creates the card
	 * @param onBackend reads everything of a card, then verifies it
	 * @param onDevice  verifies a card while it is read
	 */

	public ReadBothWaysAssert(Supplier<EmulatedMts7Card> card, Mts7CardVerification onBackend, Mts7CardVerification onDevice) {
		super(card, ReadBothWaysAssert.class);
		this.onBackend = onBackend;
		this.onDevice = onDevice;
	}

	/**
	 * The card is verified, with its trust chain, on the backend and on the device.
	 *
	 * @return this
	 */

	public ReadBothWaysAssert isVerified() {
		isVerified("backend", onBackend);
		isVerified("device", onDevice);
		return this;
	}

	private void isVerified(String way, Mts7CardVerification verification) {
		EmulatedMts7Card card = actual.get();
		Mts7Card verified;
		try {
			verified = verification.verify(card);
		} catch (Exception e) {
			throw new AssertionError("Expected the card to be verified on the " + way + ", but got " + e, e);
		}
		Mts7CardAssertions.assertThat(verified)
				.as("on the " + way)
				.isVerified();
		assertThat(card).hasStoppedTheReader();
	}

	/**
	 * The card is to blame, on the backend and on the device, with exactly this exception.
	 *
	 * @param expected the problem on the card side
	 * @return this
	 */

	public ReadBothWaysAssert blamesTheCardWith(Class<? extends InvalidCardMts7Exception> expected) {
		blamesTheCardWith(expected, "backend", onBackend);
		blamesTheCardWith(expected, "device", onDevice);
		return this;
	}

	private void blamesTheCardWith(Class<? extends InvalidCardMts7Exception> expected, String way, Mts7CardVerification verification) {
		EmulatedMts7Card card = actual.get();
		assertThatRead(() -> verification.verify(card))
				.as("on the " + way)
				.blamesTheCardWith(expected);
		assertThat(card).hasStoppedTheReader();
	}

	/**
	 * The card stops responding, on the backend and on the device: the reader cannot tell it from a card which was taken away, so nobody is to blame.
	 *
	 * @return this
	 */

	public ReadBothWaysAssert isLost() {
		EmulatedMts7Card card = actual.get();
		assertThatRead(() -> onBackend.verify(card))
				.as("on the backend")
				.isLost();

		EmulatedMts7Card other = actual.get();
		assertThatRead(() -> onDevice.verify(other))
				.as("on the device")
				.isLost();
		return this;
	}
}
