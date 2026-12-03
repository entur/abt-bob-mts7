package no.entur.abt.bob.mts7.core.pki;

import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.interfaces.ECPrivateKey;

import no.entur.abt.bob.mts7.emulator.EmulatedMts7CardIssuer;

/**
 * The key pairs which the tests of the public keys of the card and of the issuer sign and verify with: two EC key pairs on P-256, and an RSA key pair of
 * 2048 bits, as MTS7 has. They are made once, as an RSA key pair takes a while to make. And how the issuer and the card sign with them.
 */

public abstract class AbstractKeyPairTest extends AbstractTest {

	protected static final KeyPair EC_KEY_PAIR = EmulatedMts7CardIssuer.generateEcKeyPair();

	// another EC key pair, whose signatures the public key of the first does not verify
	protected static final KeyPair OTHER_EC_KEY_PAIR = EmulatedMts7CardIssuer.generateEcKeyPair();

	protected static final KeyPair RSA_KEY_PAIR = EmulatedMts7CardIssuer.generateRsaKeyPair();

	/**
	 * Sign as the issuer does (MTS1): the hash of the data, with ES256 or RS256 by the type of the key, and an EC signature as r and s concatenated, as in
	 * JWS.
	 *
	 * @param key  the private key, EC or RSA
	 * @param data the data
	 * @return the signature
	 */

	protected static byte[] signAsIssuer(PrivateKey key, byte[] data) {
		return EmulatedMts7CardIssuer.sign(key instanceof ECPrivateKey ? "SHA256withECDSA" : "SHA256withRSA", key, data);
	}

	/**
	 * Sign as the card does to internal authenticate (MTS7 section 4.1.4): the challenge as it is, as it is a hash, and an EC signature as r and s
	 * concatenated, not DER.
	 *
	 * @param key       the private key, EC or RSA
	 * @param challenge the challenge
	 * @return the signature
	 */

	protected static byte[] signAsCard(PrivateKey key, byte[] challenge) {
		return EmulatedMts7CardIssuer.sign(key instanceof ECPrivateKey ? "NONEwithECDSA" : "NONEwithRSA", key, challenge);
	}
}
