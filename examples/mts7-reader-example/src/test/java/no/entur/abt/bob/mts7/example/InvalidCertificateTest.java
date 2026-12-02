package no.entur.abt.bob.mts7.example;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.exception.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.NonCompliantIccKeyInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.TrustChainInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.UnknownIssuerKeyInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.UnsupportedElementEncodingMts7Exception;
import no.entur.abt.bob.mts7.test.emulator.EmulatedMts7Card;

/**
 * What is wrong with the certificate (MTB) of a card which answers every command as a valid card does. The certificate is among the resources of the card.
 */

public class InvalidCertificateTest extends AbstractSabotagedCardTest {

	@Test
	public void testValid() throws Exception {
		verifier.assertThatCard(() -> EmulatedMts7Card.newBuilder(issuer).build()).isVerified();
	}

	@Test
	public void testSignedByAnImpostor() throws Exception {
		// forged: not signed by the issuer which it names
		verifier.assertThatCard(() -> EmulatedMts7Card.newBuilder(issuer)
				.withSigner(issuer.impostor())
				.build())
				.blamesTheCardWith(TrustChainInvalidCardMts7Exception.class);
	}

	@Test
	public void testChangedAfterItWasSigned() throws Exception {
		// forged: the issuer signature was changed
		verifier.assertThatCard(() -> EmulatedMts7Card.newBuilder(issuer)
				.withChangedIssuerSignature()
				.build())
				.blamesTheCardWith(TrustChainInvalidCardMts7Exception.class);
	}

	@Test
	public void testLongerElementLengthEncoding() throws Exception {
		// Valid CBOR, but an element is encoded with a longer length than it needs, so what the issuer signed cannot be reproduced. Anyone can encode a
		// certificate like that, so the card is to blame.
		verifier.assertThatCard(() -> EmulatedMts7Card.newBuilder(issuer)
				.withLongerElementLengthEncoding()
				.build())
				.blamesTheCardWith(UnsupportedElementEncodingMts7Exception.class);
	}

	@Test
	public void testAnotherMajorVersion() throws Exception {
		// The major version (v) is next to the Issuer Signed Ticket Bundle (p) in the MTB Container, so the issuer signature does not protect it: it can
		// be changed in the certificate of a valid card.
		verifier.assertThatCard(() -> EmulatedMts7Card.newBuilder(issuer)
				.withMajorVersion("2")
				.build())
				.blamesTheCardWith(InvalidCardMts7Exception.class);
	}

	@Test
	public void testWithoutMajorVersion() throws Exception {
		verifier.assertThatCard(() -> EmulatedMts7Card.newBuilder(issuer)
				.withMajorVersion(null)
				.build())
				.blamesTheCardWith(InvalidCardMts7Exception.class);
	}

	@Test
	public void testUnknownKeyId() throws Exception {
		// a key which the verifier has not heard of, while it has keys
		verifier.assertThatCard(() -> EmulatedMts7Card.newBuilder(issuer)
				.withKeyId("10:2")
				.build())
				.blamesTheCardWith(UnknownIssuerKeyInvalidCardMts7Exception.class);
	}

	@Test
	public void testUnknownIssuer() throws Exception {
		// an issuer which the verifier has not heard of, while it has keys
		verifier.assertThatCard(() -> EmulatedMts7Card.newBuilder(issuer)
				.withIssuerId("12")
				.build())
				.blamesTheCardWith(UnknownIssuerKeyInvalidCardMts7Exception.class);
	}

	@Test
	public void testAlgorithmWhichIsNotInTheSpecification() throws Exception {
		// signed by the issuer, with an alg which MTS1 does not have
		verifier.assertThatCard(() -> EmulatedMts7Card.newBuilder(issuer)
				.withAlgorithm("HS256")
				.build())
				.blamesTheCardWith(InvalidCardMts7Exception.class);
	}

	@Test
	public void testWithoutAlgorithm() throws Exception {
		verifier.assertThatCard(() -> EmulatedMts7Card.newBuilder(issuer)
				.withoutAlgorithm()
				.build())
				.blamesTheCardWith(InvalidCardMts7Exception.class);
	}

	@Test
	public void testIssuerIdWhichIsNotANumber() throws Exception {
		verifier.assertThatCard(() -> EmulatedMts7Card.newBuilder(issuer)
				.withIssuerId("1x")
				.build())
				.blamesTheCardWith(InvalidCardMts7Exception.class);
	}

	@Test
	public void testCurveWhichIsNotInTheSpecification() throws Exception {
		// signed by the issuer, with a curve which MTS7 does not have
		verifier.assertThatCard(() -> EmulatedMts7Card.newBuilder(issuer)
				.withCurve("P-384")
				.build())
				.blamesTheCardWith(NonCompliantIccKeyInvalidCardMts7Exception.class);
	}

	@Test
	public void testKeyTypeWhichIsNotInTheSpecification() throws Exception {
		// signed by the issuer, with a key type which MTS7 does not have
		verifier.assertThatCard(() -> EmulatedMts7Card.newBuilder(issuer)
				.withKeyType("XX")
				.build())
				.blamesTheCardWith(NonCompliantIccKeyInvalidCardMts7Exception.class);
	}

	@Test
	public void testWithoutTokenPublicKey() throws Exception {
		// a certificate without the public key of the card
		verifier.assertThatCard(() -> EmulatedMts7Card.newBuilder(issuer)
				.withoutTokenPublicKey()
				.build())
				.blamesTheCardWith(NonCompliantIccKeyInvalidCardMts7Exception.class);
	}
}
