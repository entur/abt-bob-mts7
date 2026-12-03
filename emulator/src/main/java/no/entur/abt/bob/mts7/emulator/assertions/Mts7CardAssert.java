package no.entur.abt.bob.mts7.emulator.assertions;

import java.util.Arrays;

import org.assertj.core.api.AbstractAssert;

import no.entur.abt.bob.mts7.api.LifecycleStatus;
import no.entur.abt.bob.mts7.api.Mts7Card;
import no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7Card;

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
		return hasVerifiedKeyPair().hasVerifiedTrustChain();
	}

	/**
	 * The card proved that it has the private key for the public key in its certificate (door 3), but who issued it was not checked: by a verifier of the key
	 * pair only, or one which trusts unknown issuer keys.
	 *
	 * @return this
	 */

	public Mts7CardAssert isVerifiedWithoutTrustChain() {
		return hasVerifiedKeyPair().hasNotVerifiedTrustChain();
	}

	/**
	 * The card proved that it has the private key for the public key in its certificate (door 3), whatever is the case with its trust chain.
	 *
	 * @return this
	 */

	public Mts7CardAssert hasVerifiedKeyPair() {
		isNotNull();
		if (!actual.isVerifiedPrivateKeyPresent()) {
			failWithMessage("Expected the card to have proved that it has its private key, but it has not");
		}
		return this;
	}

	/**
	 * The card did not prove that it has its private key, as with a card which was not completely read, by a verifier which does not throw.
	 *
	 * @return this
	 */

	public Mts7CardAssert hasNotVerifiedKeyPair() {
		isNotNull();
		if (actual.isVerifiedPrivateKeyPresent()) {
			failWithMessage("Expected the card not to have proved that it has its private key, but it has");
		}
		return this;
	}

	/**
	 * The certificate of the card was signed by its issuer (door 2), whatever is the case with its key pair.
	 *
	 * @return this
	 */

	public Mts7CardAssert hasVerifiedTrustChain() {
		isNotNull();
		if (!actual.isVerifiedTrustChain()) {
			failWithMessage("Expected the trust chain of the card to be verified, but it is not");
		}
		return this;
	}

	/**
	 * Who issued the card was not checked, or not confirmed.
	 *
	 * @return this
	 */

	public Mts7CardAssert hasNotVerifiedTrustChain() {
		isNotNull();
		if (actual.isVerifiedTrustChain()) {
			failWithMessage("Expected the trust chain of the card not to be verified, but it is");
		}
		return this;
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
		if (actual.getLifecycleStatus() != lifecycleStatus) {
			failWithMessage("Expected lifecycle status %s, but it was %s", lifecycleStatus, actual.getLifecycleStatus());
		}
		return this;
	}

	private static String hex(byte[] bytes) {
		return bytes == null ? null : ByteArrayHexStringConverter.toHexString(bytes);
	}
}
