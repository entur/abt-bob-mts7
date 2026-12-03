package no.entur.abt.bob.mts7.core.pki;

import java.security.KeyPair;

import no.entur.abt.bob.mts7.emulator.EmulatedMts7CardIssuer;

/**
 * The key pairs which the tests of the public keys of the card and of the issuer sign and verify with: two EC key pairs on P-256, and an RSA key pair of
 * 2048 bits, as MTS7 has. They are made once, as an RSA key pair takes a while to make.
 */

public abstract class AbstractKeyPairTest extends AbstractTest {

	protected static final KeyPair EC_KEY_PAIR = EmulatedMts7CardIssuer.generateEcKeyPair();

	// another EC key pair, whose signatures the public key of the first does not verify
	protected static final KeyPair OTHER_EC_KEY_PAIR = EmulatedMts7CardIssuer.generateEcKeyPair();

	protected static final KeyPair RSA_KEY_PAIR = EmulatedMts7CardIssuer.generateRsaKeyPair();
}
