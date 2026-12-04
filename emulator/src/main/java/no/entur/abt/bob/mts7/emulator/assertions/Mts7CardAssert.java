package no.entur.abt.bob.mts7.emulator.assertions;

import java.util.Arrays;
import java.util.Objects;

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

	/**
	 * The issuer of the certificate of the card (iid), as the verifier read it.
	 *
	 * @param issuerIdentifier the expected issuer identifier, or null for none
	 * @return this
	 */

	public Mts7CardAssert hasIssuerIdentifier(String issuerIdentifier) {
		isNotNull();
		if (!Objects.equals(issuerIdentifier, actual.getIssuerIdentifier())) {
			failWithMessage("Expected issuer identifier %s, but it was %s", issuerIdentifier, actual.getIssuerIdentifier());
		}
		return this;
	}

	/**
	 * The key which the issuer signed the certificate of the card with (kid), as the verifier read it.
	 *
	 * @param issuerKeyIdentifier the expected identifier of the issuer key, or null for none
	 * @return this
	 */

	public Mts7CardAssert hasIssuerKeyIdentifier(String issuerKeyIdentifier) {
		isNotNull();
		if (!Objects.equals(issuerKeyIdentifier, actual.getIssuerKeyIdentifier())) {
			failWithMessage("Expected issuer key identifier %s, but it was %s", issuerKeyIdentifier, actual.getIssuerKeyIdentifier());
		}
		return this;
	}

	/**
	 * From when the certificate of the card is valid (nbf), as the verifier read it.
	 *
	 * @param notBefore the expected time, as in the certificate, or null if the certificate does not say
	 * @return this
	 */

	public Mts7CardAssert hasNotBefore(String notBefore) {
		isNotNull();
		if (!Objects.equals(notBefore, actual.getNotBefore())) {
			failWithMessage("Expected a certificate which is valid from %s, but it was %s", notBefore, actual.getNotBefore());
		}
		return this;
	}

	/**
	 * When the certificate of the card expires (exp), as the verifier read it.
	 *
	 * @param expires the expected time, as in the certificate, or null if the certificate does not say
	 * @return this
	 */

	public Mts7CardAssert hasExpires(String expires) {
		isNotNull();
		if (!Objects.equals(expires, actual.getExpires())) {
			failWithMessage("Expected a certificate which expires at %s, but it was %s", expires, actual.getExpires());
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
