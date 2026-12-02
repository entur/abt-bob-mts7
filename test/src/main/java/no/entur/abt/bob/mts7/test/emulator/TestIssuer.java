package no.entur.abt.bob.mts7.test.emulator;

import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;

/**
 * An issuer with a key pair of its own, which is generated when the issuer is created, for issuing the certificates (MTB) of {@linkplain EmulatedMts7Card}s. The
 * public key is given as the parameters of a JWK, as in the participant metadata, so that a test can give it to a verifier as a root key.
 * <p>
 * Also has the encodings which the card and the issuer share: MTS1 and MTS7 have EC signatures as r and s concatenated, and keys as JWK.
 */

public class TestIssuer {

	public static final String ES256 = "ES256";
	public static final String RS256 = "RS256";

	private static final int EC_FIELD_BYTES = 32;

	/**
	 * @param issuerId participant id of the issuer (iid)
	 * @param keyId    key id (kid)
	 * @return an issuer with a new EC (P-256) key pair, which signs with ES256
	 */

	public static TestIssuer ec(long issuerId, String keyId) {
		return new TestIssuer(issuerId, keyId, generateEcKeyPair());
	}

	/**
	 * @param issuerId participant id of the issuer (iid)
	 * @param keyId    key id (kid)
	 * @return an issuer with a new RSA (2048 bits) key pair, which signs with RS256
	 */

	public static TestIssuer rsa(long issuerId, String keyId) {
		return new TestIssuer(issuerId, keyId, generateRsaKeyPair());
	}

	public static KeyPair generateEcKeyPair() {
		try {
			KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
			generator.initialize(new ECGenParameterSpec("secp256r1"));
			return generator.generateKeyPair();
		} catch (GeneralSecurityException e) {
			throw new IllegalStateException(e);
		}
	}

	public static KeyPair generateRsaKeyPair() {
		try {
			KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
			generator.initialize(2048);
			return generator.generateKeyPair();
		} catch (GeneralSecurityException e) {
			throw new IllegalStateException(e);
		}
	}

	private final long issuerId;
	private final String keyId;
	private final KeyPair keyPair;

	public TestIssuer(long issuerId, String keyId, KeyPair keyPair) {
		this.issuerId = issuerId;
		this.keyId = keyId;
		this.keyPair = keyPair;
	}

	/**
	 * An issuer with the same issuer id and key id, but with another key pair of the same type: what it signs is not signed by this issuer.
	 *
	 * @return the impostor
	 */

	public TestIssuer impostor() {
		return new TestIssuer(issuerId, keyId, isEc() ? generateEcKeyPair() : generateRsaKeyPair());
	}

	/**
	 * Sign as the issuer does (MTS1): ES256 with r and s concatenated, or RS256.
	 *
	 * @param signedData the input to the signing function
	 * @return the issuer signature
	 */

	public byte[] sign(byte[] signedData) {
		return sign(isEc() ? "SHA256withECDSA" : "SHA256withRSA", keyPair.getPrivate(), signedData);
	}

	/**
	 * Sign, with an EC signature as r and s concatenated (and not as DER, which is what java returns).
	 *
	 * @param algorithm  the signature algorithm, as in {@linkplain Signature#getInstance(String)}
	 * @param privateKey the key
	 * @param data       the data to sign
	 * @return the signature
	 */

	public static byte[] sign(String algorithm, PrivateKey privateKey, byte[] data) {
		try {
			Signature signature = Signature.getInstance(algorithm);
			signature.initSign(privateKey);
			signature.update(data);
			byte[] result = signature.sign();
			if (algorithm.endsWith("ECDSA")) {
				return toConcatenated(result);
			}
			return result;
		} catch (GeneralSecurityException e) {
			throw new IllegalStateException(e);
		}
	}

	/**
	 * @param der a DER encoded ECDSA signature for P-256: a sequence of the two integers r and s
	 * @return r and s, each 32 bytes, concatenated
	 */

	static byte[] toConcatenated(byte[] der) {
		// 30 length 02 length r 02 length s; the lengths are below 128 for P-256
		int offset = 2;
		byte[] result = new byte[2 * EC_FIELD_BYTES];
		for (int i = 0; i < 2; i++) {
			int length = der[offset + 1] & 0xFF;
			int from = offset + 2;
			// a leading zero for the sign, or fewer bytes than the field
			int skip = Math.max(0, length - EC_FIELD_BYTES);
			int count = length - skip;
			System.arraycopy(der, from + skip, result, i * EC_FIELD_BYTES + EC_FIELD_BYTES - count, count);
			offset = from + length;
		}
		return result;
	}

	/**
	 * @param value  a number which is not negative
	 * @param length the number of bytes, or zero for as few as possible
	 * @return base64url without padding, as in a JWK
	 */

	public static String toBase64Url(BigInteger value, int length) {
		byte[] bytes = value.toByteArray();
		int skip = bytes.length > 1 && bytes[0] == 0 ? 1 : 0;
		int count = bytes.length - skip;
		byte[] result = new byte[Math.max(length, count)];
		System.arraycopy(bytes, skip, result, result.length - count, count);
		return Base64.getUrlEncoder().withoutPadding().encodeToString(result);
	}

	public long getIssuerId() {
		return issuerId;
	}

	public String getKeyId() {
		return keyId;
	}

	public PublicKey getPublicKey() {
		return keyPair.getPublic();
	}

	public boolean isEc() {
		return keyPair.getPublic() instanceof ECPublicKey;
	}

	/**
	 * @return the algorithm of the issuer signature (alg): ES256 or RS256
	 */

	public String getAlgorithm() {
		return isEc() ? ES256 : RS256;
	}

	/**
	 * @return the key type of the JWK: EC or RSA
	 */

	public String getKty() {
		return isEc() ? "EC" : "RSA";
	}

	/**
	 * @return the curve of the JWK, or null for an RSA key
	 */

	public String getCrv() {
		return isEc() ? "P-256" : null;
	}

	public String getX() {
		return isEc() ? toBase64Url(((ECPublicKey) keyPair.getPublic()).getW().getAffineX(), EC_FIELD_BYTES) : null;
	}

	public String getY() {
		return isEc() ? toBase64Url(((ECPublicKey) keyPair.getPublic()).getW().getAffineY(), EC_FIELD_BYTES) : null;
	}

	public String getN() {
		return isEc() ? null : toBase64Url(((RSAPublicKey) keyPair.getPublic()).getModulus(), 0);
	}

	public String getE() {
		return isEc() ? null : toBase64Url(((RSAPublicKey) keyPair.getPublic()).getPublicExponent(), 0);
	}
}
