package no.entur.abt.bob.mts7.core.pki;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.nimbusds.jose.crypto.impl.ECDSA;

import no.entur.abt.bob.mts7.api.exception.VerifierMts7Exception;
import no.entur.abt.bob.mts7.core.exception.NoSuchAlgorithmMts7Exception;
import no.entur.abt.bob.mts7.core.exception.TrustChainInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.UnableToConstructIssuerKeyException;

public class IssuerPublicKeyTest {

	private static KeyPair ecKeyPair;
	private static KeyPair otherEcKeyPair;
	private static KeyPair rsaKeyPair;

	private static final byte[] DATA = "the data which was signed".getBytes(StandardCharsets.UTF_8);
	private static final byte[] OTHER_DATA = "some other data".getBytes(StandardCharsets.UTF_8);

	@BeforeAll
	public static void generateKeys() throws Exception {
		KeyPairGenerator ec = KeyPairGenerator.getInstance("EC");
		ec.initialize(new ECGenParameterSpec("secp256r1"));
		ecKeyPair = ec.generateKeyPair();
		otherEcKeyPair = ec.generateKeyPair();

		KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
		rsa.initialize(2048);
		rsaKeyPair = rsa.generateKeyPair();
	}

	private static byte[] signEc(PrivateKey key, byte[] data) throws Exception {
		Signature signature = Signature.getInstance("SHA256withECDSA");
		signature.initSign(key);
		signature.update(data);
		// as in JWS, i.e. r and s concatenated
		return ECDSA.transcodeSignatureToConcat(signature.sign(), 64);
	}

	private static byte[] signRsa(PrivateKey key, byte[] data) throws Exception {
		Signature signature = Signature.getInstance("SHA256withRSA");
		signature.initSign(key);
		signature.update(data);
		return signature.sign();
	}

	private static IssuerPublicKey issuerKey(String algorithm, PublicKey publicKey) throws Exception {
		return new IssuerPublicKey(10, "10:test", publicKey, algorithm, null);
	}

	private static IssuerPublicKey ecKey() throws Exception {
		return issuerKey("SHA256withECDSA", ecKeyPair.getPublic());
	}

	private static IssuerPublicKey rsaKey() throws Exception {
		return issuerKey("SHA256withRSA", rsaKeyPair.getPublic());
	}

	@Test
	public void testGetters() throws Exception {
		IssuerPublicKey key = ecKey();

		assertEquals(10, key.getPid());
		assertEquals("10:test", key.getKid());
	}

	@Test
	public void testEcSignature() throws Exception {
		assertDoesNotThrow(() -> ecKey().verify(DATA, signEc(ecKeyPair.getPrivate(), DATA)));
	}

	@Test
	public void testEcSignatureWithOffset() throws Exception {
		byte[] buffer = new byte[DATA.length + 10];
		System.arraycopy(DATA, 0, buffer, 3, DATA.length);

		assertDoesNotThrow(() -> ecKey().verify(buffer, 3, DATA.length, signEc(ecKeyPair.getPrivate(), DATA)));
		assertThrows(TrustChainInvalidCardMts7Exception.class, () -> ecKey().verify(buffer, 0, DATA.length, signEc(ecKeyPair.getPrivate(), DATA)));
	}

	@Test
	public void testEcSignatureForOtherDataIsNotValid() throws Exception {
		assertThrows(TrustChainInvalidCardMts7Exception.class, () -> ecKey().verify(OTHER_DATA, signEc(ecKeyPair.getPrivate(), DATA)));
	}

	@Test
	public void testEcSignatureFromOtherKeyIsNotValid() throws Exception {
		assertThrows(TrustChainInvalidCardMts7Exception.class, () -> ecKey().verify(DATA, signEc(otherEcKeyPair.getPrivate(), DATA)));
	}

	@Test
	public void testEcSignatureInDerFormatIsNotValid() throws Exception {
		// signatures are r and s concatenated, not DER
		Signature signature = Signature.getInstance("SHA256withECDSA");
		signature.initSign(ecKeyPair.getPrivate());
		signature.update(DATA);

		assertThrows(TrustChainInvalidCardMts7Exception.class, () -> ecKey().verify(DATA, signature.sign()));
	}

	@Test
	public void testRsaSignature() throws Exception {
		assertDoesNotThrow(() -> rsaKey().verify(DATA, signRsa(rsaKeyPair.getPrivate(), DATA)));
		assertThrows(TrustChainInvalidCardMts7Exception.class, () -> rsaKey().verify(OTHER_DATA, signRsa(rsaKeyPair.getPrivate(), DATA)));
	}

	@Test
	public void testRsaSignatureWithEcSignature() throws Exception {
		assertThrows(TrustChainInvalidCardMts7Exception.class, () -> rsaKey().verify(DATA, signEc(ecKeyPair.getPrivate(), DATA)));
		assertThrows(TrustChainInvalidCardMts7Exception.class, () -> ecKey().verify(DATA, signRsa(rsaKeyPair.getPrivate(), DATA)));
	}

	@Test
	public void testMalformedInputIsNotValid() throws Exception {
		assertThrows(TrustChainInvalidCardMts7Exception.class, () -> ecKey().verify(DATA, new byte[0]));
		assertThrows(TrustChainInvalidCardMts7Exception.class, () -> ecKey().verify(DATA, new byte[63]));
		assertThrows(TrustChainInvalidCardMts7Exception.class, () -> ecKey().verify(DATA, new byte[64]));
		assertThrows(TrustChainInvalidCardMts7Exception.class, () -> ecKey().verify(DATA, new byte[65]));
	}

	@Test
	public void testMisuseIsNotInvalidCard() throws Exception {
		// a bug of the caller, which must not be reported as a problem on the card side
		assertThrows(NullPointerException.class, () -> ecKey().verify(DATA, null));
		assertThrows(NullPointerException.class, () -> ecKey().verify(null, signEc(ecKeyPair.getPrivate(), DATA)));
		assertThrows(IllegalArgumentException.class, () -> ecKey().verify(DATA, 0, DATA.length + 1, signEc(ecKeyPair.getPrivate(), DATA)));
		assertThrows(IllegalArgumentException.class, () -> ecKey().verify(DATA, -1, 1, signEc(ecKeyPair.getPrivate(), DATA)));
	}

	@Test
	public void testJwsAlgorithm() throws Exception {
		assertEquals("ES256", ecKey().getJwsAlgorithm());
		assertEquals("RS256", rsaKey().getJwsAlgorithm());
		assertNull(issuerKey("SHA384withECDSA", ecKeyPair.getPublic()).getJwsAlgorithm());
	}

	@Test
	public void testUnavailableAlgorithmIsNotInvalidSignature() throws Exception {
		// a problem with the verifier: the security provider does not have the algorithm
		IssuerPublicKey key = new IssuerPublicKey(10, "10:test", ecKeyPair.getPublic(), "SHA256withECDSA", new Provider("Empty", "1.0", "Without algorithms") {
			private static final long serialVersionUID = 1L;
		});

		byte[] signature = signEc(ecKeyPair.getPrivate(), DATA);
		NoSuchAlgorithmMts7Exception e = assertThrows(NoSuchAlgorithmMts7Exception.class, () -> key.verify(DATA, signature));
		assertInstanceOf(NoSuchAlgorithmException.class, e.getCause());
		assertEquals("SHA256withECDSA", e.getAlgorithm());
		assertInstanceOf(VerifierMts7Exception.class, e);
	}

	@Test
	public void testKeyNotAcceptedIsNotInvalidSignature() throws Exception {
		// a problem with the verifier: the issuer key does not fit the algorithm
		IssuerPublicKey key = issuerKey("SHA256withECDSA", rsaKeyPair.getPublic());

		byte[] signature = signEc(ecKeyPair.getPrivate(), DATA);
		assertThrows(UnableToConstructIssuerKeyException.class, () -> key.verify(DATA, signature));
	}

}
