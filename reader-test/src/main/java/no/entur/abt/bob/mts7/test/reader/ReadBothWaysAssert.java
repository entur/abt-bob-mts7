package no.entur.abt.bob.mts7.test.reader;

import no.entur.abt.bob.mts7.test.Mts7CardAssertions;
import static no.entur.abt.bob.mts7.test.emulator.EmulatedMts7CardAssertions.assertThat;
import static no.entur.abt.bob.mts7.test.emulator.EmulatedMts7CardAssertions.assertThatRead;

import java.util.function.Supplier;

import org.assertj.core.api.AbstractAssert;

import no.entur.abt.bob.mts7.api.exception.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.api.Mts7Card;
import no.entur.abt.bob.mts7.test.emulator.EmulatedMts7Card;

/**
 * Assertions on a card which is read and verified in both of the ways which the library offers: on the backend, and on the device. A card is read once, so
 * the subject creates the card for each way. Each time, the reader must stop asking, whatever the card answers.
 */

public class ReadBothWaysAssert extends AbstractAssert<ReadBothWaysAssert, Supplier<EmulatedMts7Card>> {

	private final EmulatedMts7CardVerifier verifier;

	public ReadBothWaysAssert(Supplier<EmulatedMts7Card> card, EmulatedMts7CardVerifier verifier) {
		super(card, ReadBothWaysAssert.class);
		this.verifier = verifier;
	}

	/**
	 * The card is verified, with its trust chain, on the backend and on the device.
	 *
	 * @return this
	 */

	public ReadBothWaysAssert isVerified() {
		EmulatedMts7Card onBackend = actual.get();
		Mts7CardAssertions.assertThat(verify(onBackend, true))
				.as("on the backend")
				.isVerified();
		assertThat(onBackend).hasStoppedTheReader();

		EmulatedMts7Card onDevice = actual.get();
		Mts7CardAssertions.assertThat(verify(onDevice, false))
				.as("on the device")
				.isVerified();
		assertThat(onDevice).hasStoppedTheReader();
		return this;
	}

	/**
	 * The card is to blame, on the backend and on the device, with exactly this exception.
	 *
	 * @param expected the problem on the card side
	 * @return this
	 */

	public ReadBothWaysAssert blamesTheCardWith(Class<? extends InvalidCardMts7Exception> expected) {
		EmulatedMts7Card onBackend = actual.get();
		assertThatRead(() -> verifier.verifyOnBackend(onBackend))
				.as("on the backend")
				.blamesTheCardWith(expected);
		assertThat(onBackend).hasStoppedTheReader();

		EmulatedMts7Card onDevice = actual.get();
		assertThatRead(() -> verifier.verifyOnDevice(onDevice))
				.as("on the device")
				.blamesTheCardWith(expected);
		assertThat(onDevice).hasStoppedTheReader();
		return this;
	}

	/**
	 * The card stops responding, on the backend and on the device: the reader cannot tell it from a card which was taken away, so nobody is to blame.
	 *
	 * @return this
	 */

	public ReadBothWaysAssert isLost() {
		EmulatedMts7Card onBackend = actual.get();
		assertThatRead(() -> verifier.verifyOnBackend(onBackend))
				.as("on the backend")
				.isLost();

		EmulatedMts7Card onDevice = actual.get();
		assertThatRead(() -> verifier.verifyOnDevice(onDevice))
				.as("on the device")
				.isLost();
		return this;
	}

	private Mts7Card verify(EmulatedMts7Card card, boolean backend) {
		String way = backend ? "backend" : "device";
		try {
			return backend ? verifier.verifyOnBackend(card) : verifier.verifyOnDevice(card);
		} catch (Exception e) {
			throw new AssertionError("Expected the card to be verified on the " + way + ", but got " + e, e);
		}
	}
}
