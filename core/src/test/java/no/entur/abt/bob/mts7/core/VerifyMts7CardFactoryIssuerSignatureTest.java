package no.entur.abt.bob.mts7.core;

import static no.entur.abt.bob.mts7.emulator.assertions.Mts7CardAssertions.assertThat;
import no.entur.abt.bob.mts7.api.Mts7Card;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.InputStream;
import java.util.Arrays;
import java.util.List;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.ObjectMapper;

import no.entur.abt.bob.api.pm.model.ParticipantMetadata;
import no.entur.abt.bob.mts7.api.exception.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter;
import no.entur.abt.bob.mts7.core.exception.TrustChainInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.UnknownIssuerKeyInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.pki.ParticipantPublicKeys;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7Card;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7CardIssuer;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7CardResources;
import no.entur.abt.bob.mts7.mtb.CborArrayLengthEncoding;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;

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
	private static EmulatedMts7CardIssuer ecIssuer;
	private static ParticipantPublicKeys ecIssuerKeys;
	private static EmulatedMts7CardIssuer rsaIssuer;
	private static ParticipantPublicKeys rsaIssuerKeys;

	@BeforeAll
	public static void createIssuers() throws Exception {
		ecIssuer = EmulatedMts7CardIssuer.ec(77, "77:test");
		ecIssuerKeys = ParticipantPublicKeys.newBuilder()
				.withParticipant(ecIssuer.toParticipantMetadata())
				.build();

		rsaIssuer = EmulatedMts7CardIssuer.rsa(78, "78:test");
		rsaIssuerKeys = ParticipantPublicKeys.newBuilder()
				.withParticipant(rsaIssuer.toParticipantMetadata())
				.build();
	}

	private static byte[] withoutStatus(byte[] response) {
		return Arrays.copyOf(response, response.length - 2);
	}

	private static void assertTrusted(ParticipantPublicKeys issuerKeys, Mts7ApduExchanges exchanges) throws Exception {
		Mts7Card card = new VerifyMts7CardFactory(issuerKeys, RevokedCards.notChecked()).create(exchanges);

		assertThat(card).isVerified();
	}

	/**
	 * Without trustUnknownRootKeys, a card is only returned if its trust chain is verified.
	 */

	private static void assertTrustChainNotValid(String message, ParticipantPublicKeys issuerKeys, Mts7ApduExchanges exchanges) {
		InvalidCardMts7Exception e = assertThrows(InvalidCardMts7Exception.class,
				() -> new VerifyMts7CardFactory(issuerKeys, RevokedCards.notChecked()).create(exchanges),
				"Card was trusted");

		assertEquals(TrustChainInvalidCardMts7Exception.class, e.getClass());
		assertEquals(message, e.getMessage());
	}

	// genuine card

	@Test
	public void testGenuineCardIsTrusted() throws Exception {
		InputStream is = getClass().getResourceAsStream("/participantMetadata.json");
		List<ParticipantMetadata> participantMetadata = Arrays.asList(new ObjectMapper().readValue(is, ParticipantMetadata[].class));
		ParticipantPublicKeys realIssuers = ParticipantPublicKeys.newBuilder()
				.withParticipants(participantMetadata)
				.build();

		Mts7ApduPayloads payloads = new Mts7ApduPayloads();
		payloads.setSelectApplicationOutput(withoutStatus(SELECT_APPLICATION_RESPONSE));
		payloads.setGetDataOutput(withoutStatus(GET_DATA_RESPONSE));
		payloads.setInternalAuthenticateInput(new byte[32]);
		payloads.setInternalAuthenticateOutput(withoutStatus(SIGNATURE_RESPONSE));

		Mts7Card card = new VerifyMts7CardFactory(realIssuers, RevokedCards.notChecked()).create(payloads);

		assertThat(card).isVerified();
	}

	// forgeries, which name an issuer key which the verifier has

	@Test
	public void testGarbageIssuerSignatureIsRejected() throws Exception {
		byte[] garbage = new byte[64];
		Arrays.fill(garbage, (byte) 0x42);

		Mts7ApduExchanges exchanges = EmulatedMts7Card.newBuilder(ecIssuer)
				.withIssuerSignature(garbage)
				.build()
				.read();
		assertTrustChainNotValid("Issuer signature is not valid", ecIssuerKeys, exchanges);
	}

	@Test
	public void testZeroIssuerSignatureOnSelfIssuedCardIsRejected() throws Exception {
		// own key pair, header which names the issuer, no valid issuer signature
		Mts7ApduExchanges exchanges = EmulatedMts7Card.newBuilder(ecIssuer)
				.withIssuerSignature(new byte[64])
				.build()
				.read();
		assertTrustChainNotValid("Malformed issuer signature", ecIssuerKeys, exchanges);
	}

	@Test
	public void testSwappedTokenPublicKeyIsRejected() throws Exception {
		// the issuer signature of a genuine certificate, on a certificate with our own token public key
		byte[] genuineIssuerSignature = EmulatedMts7CardResources.newBuilder(ecIssuer).build().getIssuerSignature();

		Mts7ApduExchanges exchanges = EmulatedMts7Card.newBuilder(ecIssuer)
				.withIssuerSignature(genuineIssuerSignature)
				.build()
				.read();
		assertTrustChainNotValid("Issuer signature is not valid", ecIssuerKeys,
				exchanges);
	}

	@Test
	public void testSignatureFromAnotherIssuerKeyIsRejected() throws Exception {
		// a perfectly valid issuer signature, but not from the key we trust for this key id
		Mts7ApduExchanges exchanges = EmulatedMts7Card.newBuilder(ecIssuer)
				.withSigner(ecIssuer.impostor())
				.build()
				.read();
		assertTrustChainNotValid("Issuer signature is not valid", ecIssuerKeys, exchanges);
	}

	@Test
	public void testSignatureOverRawConcatenationIsRejected() throws Exception {
		// the signed data is the CBOR array of the elements, not the elements joined together
		Mts7ApduExchanges exchanges = EmulatedMts7Card.newBuilder(ecIssuer)
				.withIssuerSignatureOverConcatenatedElements()
				.build()
				.read();
		assertTrustChainNotValid("Issuer signature is not valid", ecIssuerKeys,
				exchanges);
	}

	@Test
	public void testSignatureNotCoveringAllElementsIsRejected() throws Exception {
		// signed the header only
		Mts7ApduExchanges exchanges = EmulatedMts7Card.newBuilder(ecIssuer)
				.withIssuerSignatureOverHeaderOnly()
				.build()
				.read();
		assertTrustChainNotValid("Issuer signature is not valid", ecIssuerKeys,
				exchanges);
	}

	@Test
	public void testUnknownIssuerKeyIdIsRejected() throws Exception {
		// correctly signed by the issuer, with a key id which the verifier does not have
		Mts7ApduExchanges exchanges = EmulatedMts7Card.newBuilder(ecIssuer)
				.withKeyId("77:unknown")
				.build()
				.read();

		UnknownIssuerKeyInvalidCardMts7Exception e = assertThrows(UnknownIssuerKeyInvalidCardMts7Exception.class,
				() -> new VerifyMts7CardFactory(ecIssuerKeys, RevokedCards.notChecked()).create(exchanges));
		assertEquals(77, e.getIssuerId());
		assertEquals("77:unknown", e.getKeyId());
	}

	// cards which are correctly signed by an issuer we know

	@Test
	public void testCardWithIndefiniteLengthBundleIsTrusted() throws Exception {
		// MTS1 section 2.3: the issuer signs the array in the representation in which it assembles the bundle, which the verifier must detect
		Mts7ApduExchanges exchanges = EmulatedMts7Card.newBuilder(ecIssuer)
				.withArrayLengthEncoding(CborArrayLengthEncoding.INDEFINITE_LENGTH)
				.build()
				.read();
		assertTrusted(ecIssuerKeys, exchanges);
	}

	@Test
	public void testCardWithLongerArrayLengthEncodingIsTrusted() throws Exception {
		Mts7ApduExchanges exchanges = EmulatedMts7Card.newBuilder(ecIssuer)
				.withArrayLengthEncoding(CborArrayLengthEncoding.TWO_BYTES)
				.build()
				.read();
		assertTrusted(ecIssuerKeys, exchanges);
		Mts7ApduExchanges otherExchanges = EmulatedMts7Card.newBuilder(ecIssuer)
				.withArrayLengthEncoding(CborArrayLengthEncoding.THREE_BYTES)
				.build()
				.read();
		assertTrusted(ecIssuerKeys, otherExchanges);
	}

	@Test
	public void testCardSignedByEcIssuerIsTrusted() throws Exception {
		Mts7ApduExchanges exchanges = EmulatedMts7Card.newBuilder(ecIssuer).build().read();
		assertTrusted(ecIssuerKeys, exchanges);
	}

	@Test
	public void testCardSignedByRsaIssuerIsTrusted() throws Exception {
		// the card has an EC key, but the issuer signature is RS256
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(rsaIssuer).build();
		Mts7ApduExchanges exchanges = card.read();
		assertTrusted(rsaIssuerKeys, exchanges);
	}

	@Test
	public void testCardSignedByWrongRsaIssuerKeyIsRejected() throws Exception {
		Mts7ApduExchanges exchanges = EmulatedMts7Card.newBuilder(rsaIssuer)
				.withSigner(rsaIssuer.impostor())
				.build()
				.read();
		assertTrustChainNotValid("Issuer signature is not valid", rsaIssuerKeys,
				exchanges);
	}

	@Test
	public void testCardWithAlgorithmWhichDoesNotMatchTheIssuerKeyIsRejected() throws Exception {
		// signed by the RSA issuer key, but the card says ES256
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(rsaIssuer)
				.withAlgorithm("ES256")
				.build();
		Mts7ApduExchanges exchanges = card.read();
		assertTrustChainNotValid("Issuer signature algorithm ES256 does not match issuer public key 78:test of participant 78 (RS256)", rsaIssuerKeys,
				exchanges);
	}

	@Test
	public void testCardWithAlgorithmNotInTheSpecificationIsRejected() throws Exception {
		Mts7ApduExchanges exchanges = EmulatedMts7Card.newBuilder(ecIssuer)
				.withAlgorithm("HS256")
				.build()
				.read();

		// malformed, as MTS1 does not have the algorithm: not a trust chain failure
		InvalidCardMts7Exception e = assertThrows(InvalidCardMts7Exception.class,
				() -> new VerifyMts7CardFactory(ecIssuerKeys, RevokedCards.notChecked()).create(exchanges));
		assertEquals(InvalidCardMts7Exception.class, e.getClass());
		assertEquals("Issuer signature algorithm HS256 is not ES256 or RS256", e.getMessage());
	}

}
