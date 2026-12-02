package no.entur.abt.bob.mts7.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.security.Provider;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Random;

import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.dataformat.cbor.databind.CBORMapper;

import no.entur.abt.bob.mts7.api.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.api.ReaderMts7Exception;
import no.entur.abt.bob.mts7.api.VerifierMts7Exception;
import no.entur.abt.bob.mts7.core.exception.KeyPairInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.MalformedCardCommandException;
import no.entur.abt.bob.mts7.core.exception.MissingCardCommandsException;
import no.entur.abt.bob.mts7.core.exception.NoSuchAlgorithmMts7Exception;
import no.entur.abt.bob.mts7.core.exception.UnsupportedElementEncodingMts7Exception;
import no.entur.abt.bob.mts7.core.pki.IccPublicKeyFactory;
import no.entur.abt.bob.mts7.core.pki.ParticipantPublicKeys;
import no.entur.abt.bob.mts7.core.pki.ThumbprintFactory;
import no.entur.abt.bob.mts7.mtb.UnsupportedElementEncodingException;
import no.entur.abt.bob.mts7.utils.ByteArrayHexStringConverter;

public class VerifyKeyPairMts7CardFactoryTest {

	// the responses of a genuine card (with status words), the challenge being 32 zero bytes
	private static final String SELECT_APPLICATION_RESPONSE = "64296E274F10A0000007810101000A0000175F96B61D7A0593030000248A01007F660802020105020201029000";
	private static final String GET_NEXT_DATA_RESPONSE = "A26176426131617058F88358B1A663616C6765455332353663696964623130636B69646B31303A3230323330323133636D69766136636E6266703230323330363136543131303233365A6374706BA4636B74796245436363727665502D3235366178782B67524531454B772D63475F37415543306835372D54355759416E51634457597275374A776D4C476756666F6179782B706B516B6A56636832543264615F582D4B5368735141515A306A47485A483179775A47546456646236645141A05840A5D45B265A806B649F19432F05F91FAB5854AEAFCFC1B75A63072B88F2EB35BA5A7A3B53B5FC71A3C3DCC7727E9C8C9845F7DEF2756179D54D111E46E58C46039000";
	private static final String SIGNATURE_RESPONSE = "DCC5F055C2B689A3D5FBAE8ABB9892FF6B0228D05AAA69BBA435324F1E9A6D900C2B6F8DC7D43DD2D9DF47847C7ADF786E99474102E2EA1E19EDF0177221FE349000";

	// the Ticket Bundle (41 A0) with the length in an extra byte (58 01 A0), which is valid CBOR, but cannot be reproduced from its value
	private static final String UNSUPPORTED_ELEMENT_ENCODING_GET_NEXT_DATA_RESPONSE = GET_NEXT_DATA_RESPONSE.replace("58F88358B1", "58F98358B1")
			.replace("41A05840", "5801A05840");
	// as from a cloned card, which does not have the private key
	private static final String OTHER_SIGNATURE_RESPONSE = SIGNATURE_RESPONSE.replace("DCC5", "DCC6");

	private static final String SERIAL = "0000175F96B61D";

	@Test
	public void test() throws Exception {
		VerifyKeyPairMts7CardFactory factory = new VerifyKeyPairMts7CardFactory();

		Mts7Card card = factory.create(card(GET_NEXT_DATA_RESPONSE, SIGNATURE_RESPONSE));

		assertTrue(card.isVerifiedPrivateKeyPresent());
		assertFalse(card.isVerifiedTrustChain());

		assertEquals(SERIAL, ByteArrayHexStringConverter.toHexString(card.getSerial()));
	}

	@Test
	public void testCardWithoutPrivateKeyIsRejected() throws Exception {
		VerifyKeyPairMts7CardFactory factory = new VerifyKeyPairMts7CardFactory();

		assertThrows(KeyPairInvalidCardMts7Exception.class, () -> factory.create(card(GET_NEXT_DATA_RESPONSE, OTHER_SIGNATURE_RESPONSE)));
	}

	@Test
	public void testMajorVersionWhichIsMissingOrNotSupportedIsInvalidCard() throws Exception {
		// the major version (v) is next to the Issuer Signed Ticket Bundle (p) in the MTB Container, so the issuer signature does not protect it
		for (String container : new String[] { "A26176426132", "A1" }) {
			String getNextDataResponse = GET_NEXT_DATA_RESPONSE.replace("A26176426131", container);
			assertNotEquals(GET_NEXT_DATA_RESPONSE, getNextDataResponse);

			InvalidCardMts7Exception e = assertThrows(InvalidCardMts7Exception.class, () -> new VerifyKeyPairMts7CardFactory().create(card(getNextDataResponse, SIGNATURE_RESPONSE)),
					container);
			assertTrue(e.getMessage().contains("ajor version"), e.getMessage());
		}
	}

	@Test
	public void testElementEncodingWhichCannotBeReproducedIsInvalidCard() throws Exception {
		VerifyKeyPairMts7CardFactory factory = new VerifyKeyPairMts7CardFactory();

		UnsupportedElementEncodingMts7Exception e = assertThrows(UnsupportedElementEncodingMts7Exception.class,
				() -> factory.create(card(UNSUPPORTED_ELEMENT_ENCODING_GET_NEXT_DATA_RESPONSE, SIGNATURE_RESPONSE)));
		assertInstanceOf(UnsupportedElementEncodingException.class, e.getCause());
		assertInstanceOf(InvalidCardMts7Exception.class, e);
	}

	@Test
	public void testMalformedMobileTicketBundleIsInvalidCard() throws Exception {
		VerifyKeyPairMts7CardFactory factory = new VerifyKeyPairMts7CardFactory();

		InvalidCardMts7Exception e = assertThrows(InvalidCardMts7Exception.class, () -> factory.create(card("0102039000", SIGNATURE_RESPONSE)));

		assertFalse(e instanceof KeyPairInvalidCardMts7Exception);
		assertInstanceOf(IOException.class, e.getCause());
	}

	@Test
	public void testMissingResponseIsReaderProblem() throws Exception {
		// what was not read is not the fault of the card
		VerifyKeyPairMts7CardFactory factory = new VerifyKeyPairMts7CardFactory();

		Mts7ApduPayloads payloads = card(GET_NEXT_DATA_RESPONSE, SIGNATURE_RESPONSE);
		payloads.setInternalAuthenticateOutput(null);

		assertThrows(MissingCardCommandsException.class, () -> factory.create(payloads));
	}

	@Test
	public void testChallengeWhichIsNotASha256HashIsReaderProblem() throws Exception {
		VerifyKeyPairMts7CardFactory factory = new VerifyKeyPairMts7CardFactory();

		for (byte[] challenge : new byte[][] { null, new byte[0], new byte[16], new byte[33] }) {
			Mts7ApduPayloads payloads = card(GET_NEXT_DATA_RESPONSE, SIGNATURE_RESPONSE);
			payloads.setInternalAuthenticateInput(challenge);

			assertThrows(MalformedCardCommandException.class, () -> factory.create(payloads));
		}
	}

	@Test
	public void testUnavailableSignatureAlgorithmIsNotInvalidCard() throws Exception {
		// a problem with the verifier: the security provider does not have the signature algorithm of the card
		Provider empty = new Provider("Empty", "1.0", "Without algorithms") {
			private static final long serialVersionUID = 1L;
		};
		VerifyKeyPairMts7CardFactory factory = new VerifyKeyPairMts7CardFactory(new IccPublicKeyFactory(empty), new Mts7CardEnricher(), new CBORMapper(),
				new ThumbprintFactory(null));

		assertThrows(NoSuchAlgorithmMts7Exception.class, () -> factory.create(card(GET_NEXT_DATA_RESPONSE, SIGNATURE_RESPONSE)));
	}

	// the select application response is read last, by both factories

	private interface Factory {
		Mts7Card create(Mts7ApduPayloads payloads) throws Exception;
	}

	private static Factory[] factories() throws Exception {
		VerifyKeyPairMts7CardFactory keyPair = new VerifyKeyPairMts7CardFactory();
		// the root key of the card is not known, so only door 3 is checked
		VerifyMts7CardFactory trustChain = new VerifyMts7CardFactory(ParticipantPublicKeys.newBuilder().build(), null, true);
		return new Factory[] { keyPair::create, trustChain::create };
	}

	@Test
	public void testMissingSelectApplicationResponseIsReaderProblem() throws Exception {
		for (Factory factory : factories()) {
			Mts7ApduPayloads payloads = card(GET_NEXT_DATA_RESPONSE, SIGNATURE_RESPONSE);
			payloads.setSelectApplicationOutput(null);

			assertThrows(ReaderMts7Exception.class, () -> factory.create(payloads));
		}
	}

	@Test
	public void testCardWithoutPrivateKeyIsToBlameAlsoIfTheSelectApplicationResponseIsMissing() throws Exception {
		// the card is checked as far as it can be before a problem with the reader is reported
		for (Factory factory : factories()) {
			Mts7ApduPayloads payloads = card(GET_NEXT_DATA_RESPONSE, OTHER_SIGNATURE_RESPONSE);
			payloads.setSelectApplicationOutput(null);

			assertThrows(KeyPairInvalidCardMts7Exception.class, () -> factory.create(payloads));
		}
	}

	@Test
	public void testSelectApplicationResponseWhichIsNotValidIsNeverABug() throws Exception {
		// whatever the select application response is, the card is verified or one of the three sides is to blame
		byte[] valid = fromResponseApdu(SELECT_APPLICATION_RESPONSE);

		List<byte[]> responses = new ArrayList<>();
		for (int length = 0; length < valid.length; length++) {
			responses.add(Arrays.copyOf(valid, length));
		}
		for (int i = 0; i < valid.length; i++) {
			for (int value : new int[] { 0x00, 0x7F, 0x80, 0x81, 0x82, 0x84, 0xFF }) {
				byte[] changed = valid.clone();
				changed[i] = (byte) value;
				responses.add(changed);
			}
		}
		Random random = new Random(1);
		for (int i = 0; i < 2000; i++) {
			byte[] garbage = new byte[random.nextInt(64)];
			random.nextBytes(garbage);
			responses.add(garbage);
		}

		for (Factory factory : factories()) {
			for (byte[] response : responses) {
				Mts7ApduPayloads payloads = card(GET_NEXT_DATA_RESPONSE, SIGNATURE_RESPONSE);
				payloads.setSelectApplicationOutput(response);

				try {
					assertTrue(factory.create(payloads).isVerifiedPrivateKeyPresent());
				} catch (InvalidCardMts7Exception | ReaderMts7Exception | VerifierMts7Exception e) {
					// one of the three sides
				} catch (RuntimeException e) {
					throw new AssertionError(ByteArrayHexStringConverter.toHexString(response), e);
				}
			}
		}
	}

	private static Mts7ApduPayloads card(String getNextDataResponse, String signatureResponse) {
		Mts7ApduPayloads card = new Mts7ApduPayloads();
		card.setSelectApplicationOutput(fromResponseApdu(SELECT_APPLICATION_RESPONSE));
		card.setGetDataOutput(fromResponseApdu(getNextDataResponse));
		card.setInternalAuthenticateInput(new byte[32]);
		card.setInternalAuthenticateOutput(fromResponseApdu(signatureResponse));
		return card;
	}

	private static byte[] fromResponseApdu(String hex) {
		byte[] response = ByteArrayHexStringConverter.hexStringToByteArray(hex);
		byte[] payload = new byte[response.length - 2];
		System.arraycopy(response, 0, payload, 0, payload.length);
		return payload;
	}

}
