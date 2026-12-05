package no.entur.abt.bob.mts7.core.pki;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Provider;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.List;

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

	@Test
	public void testUnsupportedOkpKeyReturnsNull() throws Exception {
		MtbJwkPublic okp = new MtbJwkPublic().kty("OKP")
				.kid("12:okp")
				.crv("Ed25519")
				.x("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo");

		assertNull(issuerSignatureFactory.createIssuerPublicKey(12, okp));
	}

	@Test
	public void testNonP256EcKeyReturnsNull() throws Exception {
		KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
		generator.initialize(new ECGenParameterSpec("secp384r1"));
		KeyPair p384 = generator.generateKeyPair();
		ECPublicKey publicKey = (ECPublicKey) p384.getPublic();

		MtbJwkPublic jwk = new MtbJwkPublic().kty("EC")
				.kid("13:p384")
				.crv("P-384")
				.x(base64Url(publicKey.getW().getAffineX(), 48))
				.y(base64Url(publicKey.getW().getAffineY(), 48));

		assertNull(issuerSignatureFactory.createIssuerPublicKey(13, jwk));
	}

	@Test
	public void testProviderIsUsedForKeyConstruction() throws Exception {
		Provider ecDelegate = Signature.getInstance("SHA256withECDSA").getProvider();
		List<String> ecKeyFactoryLookups = new ArrayList<>();
		Provider ecTracking = new TrackingProvider(ecDelegate, ecKeyFactoryLookups);

		ECPublicKey ecPublicKey = (ECPublicKey) EC_KEY_PAIR.getPublic();
		MtbJwkPublic ecJwk = new MtbJwkPublic().kty("EC")
				.kid("14:ec")
				.crv("P-256")
				.x(base64Url(ecPublicKey.getW().getAffineX(), 32))
				.y(base64Url(ecPublicKey.getW().getAffineY(), 32));

		assertNotNull(new IssuerSignatureFactory(ecTracking).createIssuerPublicKey(14, ecJwk));
		assertTrue(ecKeyFactoryLookups.contains("EC"));

		Provider rsaDelegate = Signature.getInstance("SHA256withRSA").getProvider();
		List<String> rsaKeyFactoryLookups = new ArrayList<>();
		Provider rsaTracking = new TrackingProvider(rsaDelegate, rsaKeyFactoryLookups);

		RSAPublicKey rsaPublicKey = (RSAPublicKey) RSA_KEY_PAIR.getPublic();
		MtbJwkPublic rsaJwk = new MtbJwkPublic().kty("RSA")
				.kid("15:rsa")
				.n(base64Url(rsaPublicKey.getModulus(), (rsaPublicKey.getModulus().bitLength() + 7) / 8))
				.e(base64Url(rsaPublicKey.getPublicExponent(), (rsaPublicKey.getPublicExponent().bitLength() + 7) / 8));

		assertNotNull(new IssuerSignatureFactory(rsaTracking).createIssuerPublicKey(15, rsaJwk));
		assertTrue(rsaKeyFactoryLookups.contains("RSA"));
	}

	private static final class TrackingProvider extends Provider {

		private final Provider delegate;
		private final List<String> keyFactoryLookups;

		@SuppressWarnings("deprecation")
		private TrackingProvider(Provider delegate, List<String> keyFactoryLookups) {
			super("Tracking-" + delegate.getName(), 1.0, "");
			this.delegate = delegate;
			this.keyFactoryLookups = keyFactoryLookups;
		}

		@Override
		public Service getService(String type, String algorithm) {
			if ("KeyFactory".equals(type)) {
				keyFactoryLookups.add(algorithm);
			}
			return delegate.getService(type, algorithm);
		}

	}

}
