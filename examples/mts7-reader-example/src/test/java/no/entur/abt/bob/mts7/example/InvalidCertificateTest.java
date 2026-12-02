package no.entur.abt.bob.mts7.example;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.NonCompliantIccKeyInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.TrustChainInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.UnknownIssuerKeyInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.UnsupportedElementEncodingMts7Exception;

/**
 * What is wrong with the certificate (MTB) of a card which answers every command as a valid card does. The certificate is among the resources of the card.
 */

public class InvalidCertificateTest extends AbstractSabotagedCardTest {

	@Test
	public void testValid() throws Exception {
		assertVerified(() -> card(resources()));
	}

	@Test
	public void testSignedByAnImpostor() throws Exception {
		// forged: not signed by the issuer which it names
		assertInvalidCard(TrustChainInvalidCardMts7Exception.class, () -> card(resources().withSigner(issuer.impostor())));
	}

	@Test
	public void testChangedAfterItWasSigned() throws Exception {
		// forged: the issuer signature was changed
		assertInvalidCard(TrustChainInvalidCardMts7Exception.class, () -> card(resources().withChangedIssuerSignature()));
	}

	@Test
	public void testLongerElementLengthEncoding() throws Exception {
		// Valid CBOR, but an element is encoded with a longer length than it needs, so what the issuer signed cannot be reproduced. Anyone can encode a
		// certificate like that, so the card is to blame.
		assertInvalidCard(UnsupportedElementEncodingMts7Exception.class, () -> card(resources().withLongerElementLengthEncoding()));
	}

	@Test
	public void testAnotherMajorVersion() throws Exception {
		// The major version (v) is next to the Issuer Signed Ticket Bundle (p) in the MTB Container, so the issuer signature does not protect it: it can
		// be changed in the certificate of a valid card.
		assertInvalidCard(InvalidCardMts7Exception.class, () -> card(resources().withMajorVersion("2")));
	}

	@Test
	public void testWithoutMajorVersion() throws Exception {
		assertInvalidCard(InvalidCardMts7Exception.class, () -> card(resources().withMajorVersion(null)));
	}

	@Test
	public void testUnknownKeyId() throws Exception {
		// a key which the verifier has not heard of, while it has keys
		assertInvalidCard(UnknownIssuerKeyInvalidCardMts7Exception.class, () -> card(resources().withKeyId("10:2")));
	}

	@Test
	public void testUnknownIssuer() throws Exception {
		// an issuer which the verifier has not heard of, while it has keys
		assertInvalidCard(UnknownIssuerKeyInvalidCardMts7Exception.class, () -> card(resources().withIssuerId("12")));
	}

	@Test
	public void testAlgorithmWhichIsNotInTheSpecification() throws Exception {
		// signed by the issuer, with an alg which MTS1 does not have
		assertInvalidCard(InvalidCardMts7Exception.class, () -> card(resources().withAlgorithm("HS256")));
	}

	@Test
	public void testWithoutAlgorithm() throws Exception {
		assertInvalidCard(InvalidCardMts7Exception.class, () -> card(resources().withoutAlgorithm()));
	}

	@Test
	public void testIssuerIdWhichIsNotANumber() throws Exception {
		assertInvalidCard(InvalidCardMts7Exception.class, () -> card(resources().withIssuerId("1x")));
	}

	@Test
	public void testCurveWhichIsNotInTheSpecification() throws Exception {
		// signed by the issuer, with a curve which MTS7 does not have
		assertInvalidCard(NonCompliantIccKeyInvalidCardMts7Exception.class, () -> card(resources().withCurve("P-384")));
	}

	@Test
	public void testKeyTypeWhichIsNotInTheSpecification() throws Exception {
		// signed by the issuer, with a key type which MTS7 does not have
		assertInvalidCard(NonCompliantIccKeyInvalidCardMts7Exception.class, () -> card(resources().withKeyType("XX")));
	}

	@Test
	public void testWithoutTokenPublicKey() throws Exception {
		// a certificate without the public key of the card
		assertInvalidCard(NonCompliantIccKeyInvalidCardMts7Exception.class, () -> card(resources().withoutTokenPublicKey()));
	}
}
