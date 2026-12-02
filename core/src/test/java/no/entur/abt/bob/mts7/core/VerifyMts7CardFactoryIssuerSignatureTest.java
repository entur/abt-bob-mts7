package no.entur.abt.bob.mts7.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.InputStream;
import java.util.Arrays;
import java.util.List;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.ObjectMapper;

import no.entur.abt.bob.api.pm.model.ParticipantMetadata;
import no.entur.abt.bob.mts7.api.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.TrustChainInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.UnknownIssuerKeyInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.pki.ParticipantPublicKeys;
import no.entur.abt.bob.mts7.mtb.CborArrayLengthEncoding;
import no.entur.abt.bob.mts7.test.emulator.EmulatedMts7Card;
import no.entur.abt.bob.mts7.test.emulator.Mts7CardResources;
import no.entur.abt.bob.mts7.test.emulator.TestIssuer;
import no.entur.abt.bob.mts7.utils.ByteArrayHexStringConverter;

/**
 * Test that the issuer signature (i.e. the trust chain) is actually verified: a card is only trusted if its token public key is vouched for by an issuer key we
 * know.
 * <p>
 * One card is a real one, from a recording. The others are emulated cards, whose certificates are issued by issuers of the test, so that what is wrong with a
 * certificate is said by name. The emulator encodes what the issuer signs itself, and does not use the library for it.
 */

public class VerifyMts7CardFactoryIssuerSignatureTest {

	// a genuine card, which was issued by an issuer in participantMetadata.json
	private static final byte[] SELECT_APPLICATION_RESPONSE = ByteArrayHexStringConverter
			.hexStringToByteArray("64296E274F10A0000007810101000A0000175F96B61D7A0593030000248A01007F660802020105020201029000");
	private static final byte[] GET_DATA_RESPONSE = ByteArrayHexStringConverter.hexStringToByteArray(
			"A26176426131617058F88358B1A663616C6765455332353663696964623130636B69646B31303A3230323330323133636D69766136636E6266703230323330363136543131303233365A6374706BA4636B74796245436363727665502D3235366178782B67524531454B772D63475F37415543306835372D54355759416E51634457597275374A776D4C476756666F6179782B706B516B6A56636832543264615F582D4B5368735141515A306A47485A483179775A47546456646236645141A05840A5D45B265A806B649F19432F05F91FAB5854AEAFCFC1B75A63072B88F2EB35BA5A7A3B53B5FC71A3C3DCC7727E9C8C9845F7DEF2756179D54D111E46E58C46039000");
	// of a challenge of zeroes
	private static final byte[] SIGNATURE_RESPONSE = ByteArrayHexStringConverter.hexStringToByteArray(
			"DCC5F055C2B689A3D5FBAE8ABB9892FF6B0228D05AAA69BBA435324F1E9A6D900C2B6F8DC7D43DD2D9DF47847C7ADF786E99474102E2EA1E19EDF0177221FE349000");

	// an issuer which signs with ES256, and one which signs with RS256, and the issuer keys of a verifier which knows the one or the other
	private static TestIssuer ecIssuer;
	private static ParticipantPublicKeys ecIssuerKeys;
	private static TestIssuer rsaIssuer;
	private static ParticipantPublicKeys rsaIssuerKeys;

	@BeforeAll
	public static void createIssuers() throws Exception {
		ecIssuer = TestIssuer.ec(77, "77:test");
		ecIssuerKeys = ParticipantPublicKeys.newBuilder().withParticipant(ecIssuer.toParticipantMetadata()).build();

		rsaIssuer = TestIssuer.rsa(78, "78:test");
		rsaIssuerKeys = ParticipantPublicKeys.newBuilder().withParticipant(rsaIssuer.toParticipantMetadata()).build();
	}

	private static byte[] withoutStatus(byte[] response) {
		return Arrays.copyOf(response, response.length - 2);
	}

	private static void assertTrusted(ParticipantPublicKeys issuerKeys, Mts7ApduPayloads payloads) throws Exception {
		Mts7Card card = new VerifyMts7CardFactory(issuerKeys).create(payloads);

		assertTrue(card.isVerifiedPrivateKeyPresent());
		assertTrue(card.isVerifiedTrustChain());
	}

	/**
	 * Without trustUnknownRootKeys, a card is only returned if its trust chain is verified.
	 */

	private static void assertTrustChainNotValid(String message, ParticipantPublicKeys issuerKeys, Mts7ApduPayloads payloads) {
		InvalidCardMts7Exception e = assertThrows(InvalidCardMts7Exception.class, () -> new VerifyMts7CardFactory(issuerKeys).create(payloads),
				"Card was trusted");

		assertEquals(TrustChainInvalidCardMts7Exception.class, e.getClass());
		assertEquals(message, e.getMessage());
	}

	// genuine card

	@Test
	public void testGenuineCardIsTrusted() throws Exception {
		InputStream is = getClass().getResourceAsStream("/participantMetadata.json");
		List<ParticipantMetadata> participantMetadata = Arrays.asList(new ObjectMapper().readValue(is, ParticipantMetadata[].class));
		ParticipantPublicKeys realIssuers = ParticipantPublicKeys.newBuilder().withParticipants(participantMetadata).build();

		Mts7ApduPayloads payloads = new Mts7ApduPayloads();
		payloads.setSelectApplicationOutput(withoutStatus(SELECT_APPLICATION_RESPONSE));
		payloads.setGetDataOutput(withoutStatus(GET_DATA_RESPONSE));
		payloads.setInternalAuthenticateInput(new byte[32]);
		payloads.setInternalAuthenticateOutput(withoutStatus(SIGNATURE_RESPONSE));

		assertTrusted(realIssuers, payloads);
	}

	// forgeries, which name an issuer key which the verifier has

	@Test
	public void testGarbageIssuerSignatureIsRejected() throws Exception {
		byte[] garbage = new byte[64];
		Arrays.fill(garbage, (byte) 0x42);

		Mts7CardResources resources = Mts7CardResources.newBuilder(ecIssuer).withIssuerSignature(garbage).build();
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(resources).build();
		Mts7ApduPayloads payloads = new Mts7ApduPayloadsFactory().createCard(card.read());
		assertTrustChainNotValid("Issuer signature is not valid", ecIssuerKeys, payloads);
	}

	@Test
	public void testZeroIssuerSignatureOnSelfIssuedCardIsRejected() throws Exception {
		// own key pair, header which names the issuer, no valid issuer signature
		Mts7CardResources resources = Mts7CardResources.newBuilder(ecIssuer).withIssuerSignature(new byte[64]).build();
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(resources).build();
		Mts7ApduPayloads payloads = new Mts7ApduPayloadsFactory().createCard(card.read());
		assertTrustChainNotValid("Malformed issuer signature", ecIssuerKeys, payloads);
	}

	@Test
	public void testSwappedTokenPublicKeyIsRejected() throws Exception {
		// the issuer signature of a genuine certificate, on a certificate with our own token public key
		byte[] genuineIssuerSignature = Mts7CardResources.newBuilder(ecIssuer).build().getIssuerSignature();

		Mts7CardResources resources = Mts7CardResources.newBuilder(ecIssuer).withIssuerSignature(genuineIssuerSignature).build();
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(resources).build();
		Mts7ApduPayloads payloads = new Mts7ApduPayloadsFactory().createCard(card.read());
		assertTrustChainNotValid("Issuer signature is not valid", ecIssuerKeys,
				payloads);
	}

	@Test
	public void testSignatureFromAnotherIssuerKeyIsRejected() throws Exception {
		// a perfectly valid issuer signature, but not from the key we trust for this key id
		Mts7CardResources resources = Mts7CardResources.newBuilder(ecIssuer).withSigner(ecIssuer.impostor()).build();
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(resources).build();
		Mts7ApduPayloads payloads = new Mts7ApduPayloadsFactory().createCard(card.read());
		assertTrustChainNotValid("Issuer signature is not valid", ecIssuerKeys, payloads);
	}

	@Test
	public void testSignatureOverRawConcatenationIsRejected() throws Exception {
		// the signed data is the CBOR array of the elements, not the elements joined together
		Mts7CardResources resources = Mts7CardResources.newBuilder(ecIssuer).withIssuerSignatureOverConcatenatedElements().build();
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(resources).build();
		Mts7ApduPayloads payloads = new Mts7ApduPayloadsFactory().createCard(card.read());
		assertTrustChainNotValid("Issuer signature is not valid", ecIssuerKeys,
				payloads);
	}

	@Test
	public void testSignatureNotCoveringAllElementsIsRejected() throws Exception {
		// signed the header only
		Mts7CardResources resources = Mts7CardResources.newBuilder(ecIssuer).withIssuerSignatureOverHeaderOnly().build();
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(resources).build();
		Mts7ApduPayloads payloads = new Mts7ApduPayloadsFactory().createCard(card.read());
		assertTrustChainNotValid("Issuer signature is not valid", ecIssuerKeys,
				payloads);
	}

	@Test
	public void testUnknownIssuerKeyIdIsRejected() throws Exception {
		// correctly signed by the issuer, with a key id which the verifier does not have
		Mts7CardResources resources = Mts7CardResources.newBuilder(ecIssuer).withKeyId("77:unknown").build();
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(resources).build();
		Mts7ApduPayloads payloads = new Mts7ApduPayloadsFactory().createCard(card.read());

		UnknownIssuerKeyInvalidCardMts7Exception e = assertThrows(UnknownIssuerKeyInvalidCardMts7Exception.class,
				() -> new VerifyMts7CardFactory(ecIssuerKeys).create(payloads));
		assertEquals(77, e.getIssuerId());
		assertEquals("77:unknown", e.getKeyId());
	}

	// cards which are correctly signed by an issuer we know

	@Test
	public void testCardWithIndefiniteLengthBundleIsTrusted() throws Exception {
		// MTS1 section 2.3: the issuer signs the array in the representation in which it assembles the bundle, which the verifier must detect
		Mts7CardResources resources = Mts7CardResources.newBuilder(ecIssuer).withArrayLengthEncoding(CborArrayLengthEncoding.INDEFINITE_LENGTH).build();
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(resources).build();
		Mts7ApduPayloads payloads = new Mts7ApduPayloadsFactory().createCard(card.read());
		assertTrusted(ecIssuerKeys, payloads);
	}

	@Test
	public void testCardWithLongerArrayLengthEncodingIsTrusted() throws Exception {
		Mts7CardResources resources = Mts7CardResources.newBuilder(ecIssuer).withArrayLengthEncoding(CborArrayLengthEncoding.TWO_BYTES).build();
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(resources).build();
		Mts7ApduPayloads payloads = new Mts7ApduPayloadsFactory().createCard(card.read());
		assertTrusted(ecIssuerKeys, payloads);
		Mts7CardResources otherResources = Mts7CardResources.newBuilder(ecIssuer).withArrayLengthEncoding(CborArrayLengthEncoding.THREE_BYTES).build();
		EmulatedMts7Card otherCard = EmulatedMts7Card.newBuilder(otherResources).build();
		Mts7ApduPayloads otherPayloads = new Mts7ApduPayloadsFactory().createCard(otherCard.read());
		assertTrusted(ecIssuerKeys, otherPayloads);
	}

	@Test
	public void testCardSignedByEcIssuerIsTrusted() throws Exception {
		Mts7CardResources resources = Mts7CardResources.newBuilder(ecIssuer).build();
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(resources).build();
		Mts7ApduPayloads payloads = new Mts7ApduPayloadsFactory().createCard(card.read());
		assertTrusted(ecIssuerKeys, payloads);
	}

	@Test
	public void testCardSignedByRsaIssuerIsTrusted() throws Exception {
		// the card has an EC key, but the issuer signature is RS256
		Mts7CardResources resources = Mts7CardResources.newBuilder(rsaIssuer).build();
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(resources).build();
		Mts7ApduPayloads payloads = new Mts7ApduPayloadsFactory().createCard(card.read());
		assertTrusted(rsaIssuerKeys, payloads);
	}

	@Test
	public void testCardSignedByWrongRsaIssuerKeyIsRejected() throws Exception {
		Mts7CardResources resources = Mts7CardResources.newBuilder(rsaIssuer).withSigner(rsaIssuer.impostor()).build();
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(resources).build();
		Mts7ApduPayloads payloads = new Mts7ApduPayloadsFactory().createCard(card.read());
		assertTrustChainNotValid("Issuer signature is not valid", rsaIssuerKeys,
				payloads);
	}

	@Test
	public void testCardWithAlgorithmWhichDoesNotMatchTheIssuerKeyIsRejected() throws Exception {
		// signed by the RSA issuer key, but the card says ES256
		Mts7CardResources resources = Mts7CardResources.newBuilder(rsaIssuer).withAlgorithm("ES256").build();
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(resources).build();
		Mts7ApduPayloads payloads = new Mts7ApduPayloadsFactory().createCard(card.read());
		assertTrustChainNotValid("Issuer signature algorithm ES256 does not match issuer public key 78:test of participant 78 (RS256)", rsaIssuerKeys,
				payloads);
	}

	@Test
	public void testCardWithAlgorithmNotInTheSpecificationIsRejected() throws Exception {
		Mts7CardResources resources = Mts7CardResources.newBuilder(ecIssuer).withAlgorithm("HS256").build();
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(resources).build();
		Mts7ApduPayloads payloads = new Mts7ApduPayloadsFactory().createCard(card.read());

		// malformed, as MTS1 does not have the algorithm: not a trust chain failure
		InvalidCardMts7Exception e = assertThrows(InvalidCardMts7Exception.class, () -> new VerifyMts7CardFactory(ecIssuerKeys).create(payloads));
		assertEquals(InvalidCardMts7Exception.class, e.getClass());
		assertEquals("Issuer signature algorithm HS256 is not ES256 or RS256", e.getMessage());
	}

}
