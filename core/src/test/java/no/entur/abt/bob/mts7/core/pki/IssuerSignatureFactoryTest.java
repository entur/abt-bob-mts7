package no.entur.abt.bob.mts7.core.pki;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.api.pm.model.MtbJwkPublic;
import no.entur.abt.bob.api.pm.model.ParticipantMetadata;

public class IssuerSignatureFactoryTest extends AbstractKeyPairTest {

	private static final byte[] DATA = "the data which was signed".getBytes(StandardCharsets.UTF_8);

	private final IssuerSignatureFactory issuerSignatureFactory = new IssuerSignatureFactory();

	public IssuerSignatureFactoryTest() throws Exception {
	}

	@Test
	public void testEcKey() throws Exception {
		ECPublicKey publicKey = (ECPublicKey) EC_KEY_PAIR.getPublic();

		// no alg, as in the participant metadata
		MtbJwkPublic jwk = new MtbJwkPublic().kty("EC")
				.kid("10:ec")
				.crv("P-256")
				.x(base64Url(publicKey.getW().getAffineX(), 32))
				.y(base64Url(publicKey.getW().getAffineY(), 32));

		IssuerPublicKey issuerPublicKey = issuerSignatureFactory.createIssuerPublicKey(10, jwk);
		assertNotNull(issuerPublicKey);
		assertEquals(10, issuerPublicKey.getPid());
		assertEquals("10:ec", issuerPublicKey.getKid());

		assertDoesNotThrow(() -> issuerPublicKey.verify(DATA, signAsIssuer(EC_KEY_PAIR.getPrivate(), DATA)));
	}

	@Test
	public void testRsaKey() throws Exception {
		RSAPublicKey publicKey = (RSAPublicKey) RSA_KEY_PAIR.getPublic();

		MtbJwkPublic jwk = new MtbJwkPublic().kty("RSA")
				.kid("11:rsa")
				.n(base64Url(publicKey.getModulus(), (publicKey.getModulus().bitLength() + 7) / 8))
				.e(base64Url(publicKey.getPublicExponent(), (publicKey.getPublicExponent().bitLength() + 7) / 8));

		IssuerPublicKey issuerPublicKey = issuerSignatureFactory.createIssuerPublicKey(11, jwk);
		assertNotNull(issuerPublicKey);
		assertEquals(11, issuerPublicKey.getPid());
		assertEquals("11:rsa", issuerPublicKey.getKid());

		assertDoesNotThrow(() -> issuerPublicKey.verify(DATA, signAsIssuer(RSA_KEY_PAIR.getPrivate(), DATA)));
	}

	@Test
	public void testAllKeysInParticipantMetadata() throws Exception {
		int ec = 0;
		int rsa = 0;
		for (ParticipantMetadata p : participantMetadata) {
			for (MtbJwkPublic jwk : p.getMtbPublicKeys()) {
				IssuerPublicKey issuerPublicKey = issuerSignatureFactory.createIssuerPublicKey(p.getPid(), jwk);

				// the participant metadata does not contain an alg
				assertNotNull(issuerPublicKey, p.getPid() + " " + jwk.getKid());
				assertEquals(jwk.getKid(), issuerPublicKey.getKid());

				if (jwk.getKty().equals("EC")) {
					ec++;
				} else {
					rsa++;
				}
			}
		}
		assertTrue(ec > 0);
		assertTrue(rsa > 0);
	}

}
