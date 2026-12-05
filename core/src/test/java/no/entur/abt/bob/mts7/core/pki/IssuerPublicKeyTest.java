package no.entur.abt.bob.mts7.core.pki;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;
import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Signature;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.exception.VerifierMts7Exception;
import no.entur.abt.bob.mts7.core.exception.NoSuchAlgorithmMts7Exception;
import no.entur.abt.bob.mts7.core.exception.TrustChainInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.UnableToConstructIssuerKeyException;

public class IssuerPublicKeyTest extends AbstractKeyPairTest {

	private static final byte[] DATA = "the data which was signed".getBytes(StandardCharsets.UTF_8);
	private static final byte[] OTHER_DATA = "some other data".getBytes(StandardCharsets.UTF_8);

	private static IssuerPublicKey issuerKey(String algorithm, PublicKey publicKey) throws Exception {
		return new IssuerPublicKey(10, "10:test", publicKey, algorithm, null);
	}

	private static IssuerPublicKey ecKey() throws Exception {
		return issuerKey("SHA256withECDSA", EC_KEY_PAIR.getPublic());
	}

	private static IssuerPublicKey rsaKey() throws Exception {
		return issuerKey("SHA256withRSA", RSA_KEY_PAIR.getPublic());
	}

	@Test
	public void testGetters() throws Exception {
		IssuerPublicKey key = ecKey();

		assertEquals(10, key.getPid());
		assertEquals("10:test", key.getKid());
	}

	@Test
	public void testEcSignature() throws Exception {
		assertDoesNotThrow(() -> ecKey().verify(DATA, signAsIssuer(EC_KEY_PAIR.getPrivate(), DATA)));
	}

	@Test
	public void testEcSignatureWithOffset() throws Exception {
		byte[] buffer = new byte[DATA.length + 10];
		System.arraycopy(DATA, 0, buffer, 3, DATA.length);

		assertDoesNotThrow(() -> ecKey().verify(buffer, 3, DATA.length, signAsIssuer(EC_KEY_PAIR.getPrivate(), DATA)));
		assertThrows(TrustChainInvalidCardMts7Exception.class, () -> ecKey().verify(buffer, 0, DATA.length, signAsIssuer(EC_KEY_PAIR.getPrivate(), DATA)));
	}

	@Test
	public void testEcSignatureForOtherDataIsNotValid() throws Exception {
		assertThrows(TrustChainInvalidCardMts7Exception.class, () -> ecKey().verify(OTHER_DATA, signAsIssuer(EC_KEY_PAIR.getPrivate(), DATA)));
	}

	@Test
	public void testEcSignatureFromOtherKeyIsNotValid() throws Exception {
		assertThrows(TrustChainInvalidCardMts7Exception.class, () -> ecKey().verify(DATA, signAsIssuer(OTHER_EC_KEY_PAIR.getPrivate(), DATA)));
	}

	@Test
	public void testEcSignatureInDerFormatIsNotValid() throws Exception {
		// signatures are r and s concatenated, not DER
		Signature signature = Signature.getInstance("SHA256withECDSA");
		signature.initSign(EC_KEY_PAIR.getPrivate());
		signature.update(DATA);

		assertThrows(TrustChainInvalidCardMts7Exception.class, () -> ecKey().verify(DATA, signature.sign()));
	}

	@Test
	public void testRsaSignature() throws Exception {
		assertDoesNotThrow(() -> rsaKey().verify(DATA, signAsIssuer(RSA_KEY_PAIR.getPrivate(), DATA)));
		assertThrows(TrustChainInvalidCardMts7Exception.class, () -> rsaKey().verify(OTHER_DATA, signAsIssuer(RSA_KEY_PAIR.getPrivate(), DATA)));
	}

	@Test
	public void testRsaSignatureWithEcSignature() throws Exception {
		assertThrows(TrustChainInvalidCardMts7Exception.class, () -> rsaKey().verify(DATA, signAsIssuer(EC_KEY_PAIR.getPrivate(), DATA)));
		assertThrows(TrustChainInvalidCardMts7Exception.class, () -> ecKey().verify(DATA, signAsIssuer(RSA_KEY_PAIR.getPrivate(), DATA)));
	}

	@Test
	public void testMalformedInputIsNotValid() throws Exception {
		assertThrows(TrustChainInvalidCardMts7Exception.class, () -> ecKey().verify(DATA, new byte[0]));
		assertThrows(TrustChainInvalidCardMts7Exception.class, () -> ecKey().verify(DATA, new byte[63]));
		assertThrows(TrustChainInvalidCardMts7Exception.class, () -> ecKey().verify(DATA, new byte[64]));
		assertThrows(TrustChainInvalidCardMts7Exception.class, () -> ecKey().verify(DATA, new byte[65]));
	}

	@Test
	public void testPaddedEcSignatureIsNotValid() throws Exception {
		// a 66-byte signature with a leading zero before r and s would otherwise transcode to the same DER as the 64-byte signature
		byte[] valid = signAsIssuer(EC_KEY_PAIR.getPrivate(), DATA);
		byte[] padded = new byte[66];
		System.arraycopy(valid, 0, padded, 1, 32);
		System.arraycopy(valid, 32, padded, 34, 32);

		assertThrows(TrustChainInvalidCardMts7Exception.class, () -> ecKey().verify(DATA, padded));
	}

	@Test
	public void testMisuseIsNotInvalidCard() throws Exception {
		// a bug of the caller, which must not be reported as a problem on the card side
		assertThrows(NullPointerException.class, () -> ecKey().verify(DATA, null));
		assertThrows(NullPointerException.class, () -> ecKey().verify(null, signAsIssuer(EC_KEY_PAIR.getPrivate(), DATA)));
		assertThrows(IllegalArgumentException.class, () -> ecKey().verify(DATA, 0, DATA.length + 1, signAsIssuer(EC_KEY_PAIR.getPrivate(), DATA)));
		assertThrows(IllegalArgumentException.class, () -> ecKey().verify(DATA, -1, 1, signAsIssuer(EC_KEY_PAIR.getPrivate(), DATA)));
	}

	@Test
	public void testJwsAlgorithm() throws Exception {
		assertEquals("ES256", ecKey().getJwsAlgorithm());
		assertEquals("RS256", rsaKey().getJwsAlgorithm());
		assertNull(issuerKey("SHA384withECDSA", EC_KEY_PAIR.getPublic()).getJwsAlgorithm());
	}

	@Test
	public void testUnavailableAlgorithmIsNotInvalidSignature() throws Exception {
		// a problem with the verifier: the security provider does not have the algorithm
		IssuerPublicKey key = new IssuerPublicKey(10, "10:test", EC_KEY_PAIR.getPublic(), "SHA256withECDSA", new Provider("Empty", "1.0", "Without algorithms") {
			private static final long serialVersionUID = 1L;
		});

		byte[] signature = signAsIssuer(EC_KEY_PAIR.getPrivate(), DATA);
		NoSuchAlgorithmMts7Exception e = assertThrows(NoSuchAlgorithmMts7Exception.class, () -> key.verify(DATA, signature));
		assertInstanceOf(NoSuchAlgorithmException.class, e.getCause());
		assertEquals("SHA256withECDSA", e.getAlgorithm());
		assertInstanceOf(VerifierMts7Exception.class, e);
	}

	@Test
	public void testKeyNotAcceptedIsNotInvalidSignature() throws Exception {
		// a problem with the verifier: the issuer key does not fit the algorithm
		IssuerPublicKey key = issuerKey("SHA256withECDSA", RSA_KEY_PAIR.getPublic());

		byte[] signature = signAsIssuer(EC_KEY_PAIR.getPrivate(), DATA);
		assertThrows(UnableToConstructIssuerKeyException.class, () -> key.verify(DATA, signature));
	}

}
