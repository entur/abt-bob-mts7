package no.entur.abt.bob.mts7.core.pki;

import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.RSAPublicKeySpec;
import java.util.HashMap;
import java.util.Map;

import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.RSAKey;

import no.entur.abt.bob.api.pm.model.MtbJwkPublic;
import no.entur.abt.bob.mts7.core.exception.UnableToConstructIssuerKeyException;

/**
 * Create issuer keys from participant metadata. Instances are thread safe (and so can be shared), unless a subclass is not.
 */

public class IssuerSignatureFactory {

	protected final Provider provider;

	public IssuerSignatureFactory() throws NoSuchAlgorithmException {
		this(null);
	}

	public IssuerSignatureFactory(Provider provider) {
		this.provider = provider;
	}

	/**
	 * Create an issuer key which can be shared between threads.
	 *
	 * @param pid       participant id
	 * @param jwkPublic key
	 * @return an issuer key, or null if the type of key is not supported
	 * @throws UnableToConstructIssuerKeyException if the key could not be parsed or used
	 */

	public IssuerPublicKey createIssuerPublicKey(long pid, MtbJwkPublic jwkPublic) throws UnableToConstructIssuerKeyException {
		try {
			JWK jwk = JWK.parse(convert(jwkPublic));

			// select on the type of the key; the alg of the JWK is not part of the participant metadata
			PublicKey key;
			String algorithm;
			if (jwk instanceof RSAKey) {
				key = toRsaPublicKey((RSAKey) jwk);
				algorithm = "SHA256withRSA";
			} else if (jwk instanceof ECKey) {
				ECKey ecKey = (ECKey) jwk;
				if (!Curve.P_256.equals(ecKey.getCurve())) {
					return null;
				}
				key = ecKey.toECPublicKey(provider);
				algorithm = "SHA256withECDSA";
			} else {
				return null;
			}

			// the signature constraint: a key for tickets only is kept, so that a card which is signed with it is the one to blame
			boolean ticketsOnly = jwkPublic.getBobSc() == MtbJwkPublic.BobScEnum.TICKET;

			IssuerPublicKey issuerPublicKey = new IssuerPublicKey(pid, jwkPublic.getKid(), key, algorithm, provider, ticketsOnly);

			// fail now rather than at each verification: make sure that the algorithm is available, and that the key is accepted
			Signature signature;
			if (provider != null) {
				signature = Signature.getInstance(algorithm, provider);
			} else {
				signature = Signature.getInstance(algorithm);
			}
			signature.initVerify(key);

			return issuerPublicKey;
		} catch (Exception e) {
			throw new UnableToConstructIssuerKeyException(e);
		}
	}

	private PublicKey toRsaPublicKey(RSAKey rsaKey) throws Exception {
		if (provider == null) {
			return rsaKey.toRSAPublicKey();
		}
		RSAPublicKeySpec spec = new RSAPublicKeySpec(rsaKey.getModulus().decodeToBigInteger(), rsaKey.getPublicExponent().decodeToBigInteger());
		return KeyFactory.getInstance("RSA", provider).generatePublic(spec);
	}

	private Map<String, Object> convert(MtbJwkPublic jwkPublic) {
		Map<String, Object> converted = new HashMap<>();

		converted.put("kty", jwkPublic.getKty());
		converted.put("kid", jwkPublic.getKid());
		converted.put("crv", jwkPublic.getCrv());
		converted.put("x", jwkPublic.getX());
		converted.put("y", jwkPublic.getY());
		converted.put("n", jwkPublic.getN());
		converted.put("e", jwkPublic.getE());

		return converted;
	}

}
