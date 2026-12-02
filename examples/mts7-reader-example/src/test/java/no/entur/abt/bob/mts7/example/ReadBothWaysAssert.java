package no.entur.abt.bob.mts7.example;

import static no.entur.abt.bob.mts7.test.emulator.EmulatedMts7CardAssertions.assertThatRead;

import java.util.function.Supplier;

import org.assertj.core.api.AbstractAssert;

import no.entur.abt.bob.mts7.api.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.Mts7Card;
import no.entur.abt.bob.mts7.test.emulator.EmulatedMts7Card;

/**
 * Assertions on a card which is read in both of the ways which the library offers: on the backend, where everything is read first and then verified, and on
 * the device, where the card is verified while it is read. A card is read once, so the subject creates a new card for each way.
 */

public class ReadBothWaysAssert extends AbstractAssert<ReadBothWaysAssert, Supplier<EmulatedMts7Card>> {

	public ReadBothWaysAssert(Supplier<EmulatedMts7Card> card) {
		super(card, ReadBothWaysAssert.class);
	}

	/**
	 * The card is verified, with its trust chain, on the backend and on the device.
	 *
	 * @return this
	 */

	public ReadBothWaysAssert isVerified() {
		new Mts7CardAssert(read("backend", true)).as("on the backend")
				.isVerified();
		new Mts7CardAssert(read("device", false)).as("on the device")
				.isVerified();
		return this;
	}

	/**
	 * The card is to blame, on the backend and on the device, with exactly this exception.
	 *
	 * @param expected the problem on the card side
	 * @return this
	 */

	public ReadBothWaysAssert blamesTheCardWith(Class<? extends InvalidCardMts7Exception> expected) {
		assertThatRead(() -> AbstractSabotagedCardTest.readOnBackend(actual.get())).as("on the backend")
				.blamesTheCardWith(expected);
		assertThatRead(() -> AbstractSabotagedCardTest.readOnDevice(actual.get())).as("on the device")
				.blamesTheCardWith(expected);
		return this;
	}

	/**
	 * The card stops responding, on the backend and on the device: the reader cannot tell it from a card which was taken away, so nobody is to blame.
	 *
	 * @return this
	 */

	public ReadBothWaysAssert isLost() {
		assertThatRead(() -> AbstractSabotagedCardTest.readOnBackend(actual.get())).as("on the backend")
				.isLost();
		assertThatRead(() -> AbstractSabotagedCardTest.readOnDevice(actual.get())).as("on the device")
				.isLost();
		return this;
	}

	private Mts7Card read(String way, boolean backend) {
		EmulatedMts7Card card = actual.get();
		try {
			return backend ? AbstractSabotagedCardTest.readOnBackend(card) : AbstractSabotagedCardTest.readOnDevice(card);
		} catch (Exception e) {
			throw new AssertionError("Expected the card to be verified on the " + way + ", but got " + e, e);
		}
	}
}
