package no.entur.abt.bob.mts7.test.reader;

import java.util.Arrays;

import org.assertj.core.api.AbstractAssert;

import no.entur.abt.bob.mts7.core.LifecycleStatus;
import no.entur.abt.bob.mts7.core.Mts7Card;
import no.entur.abt.bob.mts7.test.emulator.EmulatedMts7Card;
import no.entur.abt.bob.mts7.utils.ByteArrayHexStringConverter;

/**
 * Assertions on a card which a verifier returned.
 */

public class Mts7CardAssert extends AbstractAssert<Mts7CardAssert, Mts7Card> {

	public Mts7CardAssert(Mts7Card actual) {
		super(actual, Mts7CardAssert.class);
	}

	/**
	 * The card proved that it has the private key for the public key in its certificate (door 3), and its certificate was signed by its issuer (door 2).
	 *
	 * @return this
	 */

	public Mts7CardAssert isVerified() {
		hasVerifiedKeyPair();
		if (!actual.isVerifiedTrustChain()) {
			failWithMessage("Expected the trust chain of the card to be verified, but it is not");
		}
		return this;
	}

	/**
	 * The card proved that it has the private key for the public key in its certificate (door 3), but who issued it was not checked: by a verifier of the key
	 * pair only, or one which trusts unknown issuer keys.
	 *
	 * @return this
	 */

	public Mts7CardAssert isVerifiedWithoutTrustChain() {
		hasVerifiedKeyPair();
		if (actual.isVerifiedTrustChain()) {
			failWithMessage("Expected the trust chain of the card not to be verified, but it is");
		}
		return this;
	}

	private void hasVerifiedKeyPair() {
		isNotNull();
		if (!actual.isVerifiedPrivateKeyPresent()) {
			failWithMessage("Expected the card to have proved that it has its private key, but it has not");
		}
	}

	/**
	 * What the verifier read is what the emulated card has: its participant identifier, its serial, and the thumbprint of its key.
	 *
	 * @param card the emulated card which was read
	 * @return this
	 */

	public Mts7CardAssert isOf(EmulatedMts7Card card) {
		hasParticipantIdentifier(card.getResources().getParticipantId());
		hasSerial(card.getResources().getSerial());
		hasThumbprint(card.getResources().getThumbprint());
		return this;
	}

	public Mts7CardAssert hasParticipantIdentifier(int participantIdentifier) {
		isNotNull();
		if (actual.getParticipantIdentifier() == null || actual.getParticipantIdentifier() != participantIdentifier) {
			failWithMessage("Expected participant identifier %s, but it was %s", participantIdentifier, actual.getParticipantIdentifier());
		}
		return this;
	}

	public Mts7CardAssert hasSerial(byte[] serial) {
		isNotNull();
		if (!Arrays.equals(serial, actual.getSerial())) {
			failWithMessage("Expected serial %s, but it was %s", hex(serial), hex(actual.getSerial()));
		}
		return this;
	}

	public Mts7CardAssert hasThumbprint(byte[] thumbprint) {
		isNotNull();
		if (!Arrays.equals(thumbprint, actual.getThumbprint())) {
			failWithMessage("Expected thumbprint %s, but it was %s", hex(thumbprint), hex(actual.getThumbprint()));
		}
		return this;
	}

	public Mts7CardAssert hasLifecycleStatus(LifecycleStatus lifecycleStatus) {
		isNotNull();
		if (actual.getLifeCycleStatus() != lifecycleStatus) {
			failWithMessage("Expected lifecycle status %s, but it was %s", lifecycleStatus, actual.getLifeCycleStatus());
		}
		return this;
	}

	private static String hex(byte[] bytes) {
		return bytes == null ? null : ByteArrayHexStringConverter.toHexString(bytes);
	}
}
