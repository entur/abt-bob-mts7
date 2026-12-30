package no.entur.abt.bob.mts7.core;

import static no.entur.abt.bob.mts7.emulator.assertions.Mts7CardAssertions.assertThat;
import no.entur.abt.bob.mts7.api.Mts7Card;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.Provider;
import java.security.Security;
import java.time.Instant;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.cbor.databind.CBORMapper;
import com.nimbusds.jose.jwk.JWKSet;

import no.entur.abt.bob.api.pm.model.MtbJwkPublic;
import no.entur.abt.bob.api.pm.model.ParticipantMetadata;
import no.entur.abt.bob.mts7.api.exception.InsufficientCardCommandsException;
import no.entur.abt.bob.mts7.api.exception.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter;
import no.entur.abt.bob.mts7.core.exception.KeyPairInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.MissingCardCommandsException;
import no.entur.abt.bob.mts7.core.exception.NoSuchAlgorithmMts7Exception;
import no.entur.abt.bob.mts7.core.exception.OutdatedIssuerKeysException;
import no.entur.abt.bob.mts7.core.exception.TrustChainInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.UnableToConstructIssuerKeyException;
import no.entur.abt.bob.mts7.core.exception.UnknownIssuerKeyInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.UnsupportedElementEncodingMts7Exception;
import no.entur.abt.bob.mts7.core.pki.IccPublicKeyFactory;
import no.entur.abt.bob.mts7.core.pki.IssuerPublicKey;
import no.entur.abt.bob.mts7.core.pki.IssuerSignatureFactory;
import no.entur.abt.bob.mts7.core.pki.ParticipantPublicKeys;
import no.entur.abt.bob.mts7.core.pki.ThumbprintFactory;
import no.entur.abt.bob.mts7.core.pki.jws.ParticipantMetadataJwsParser;
import no.entur.abt.bob.mts7.core.pki.jws.ParticipantMetadataJwsVerifier;
import no.entur.abt.bob.mts7.core.pki.jws.VerifiedParticipantMetadata;
import no.entur.abt.bob.mts7.core.pki.jws.VerifiedParticipantMetadataFactory;
import no.entur.abt.bob.mts7.emulator.ApplicationRelatedDataBuilder;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7Card;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7CardIssuer;
import no.entur.abt.bob.mts7.mtb.UnsupportedElementEncodingException;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;

/**
 * The card factory which verifies the trust chain (door 2) and the key pair (door 3) of a card.
 * <p>
 * One card is a real one, from a recording, which is also verified with the signed participant metadata. The others are emulated cards, which are read as a
 * reader does, with a challenge which is random, so that what a card does is said by name.
 */

public class VerifyMts7CardFactoryTest {

	// the responses of a genuine card (with status words), the challenge being 32 zero bytes; its issuer is participant 10, key 10:20230213
	private static final String SELECT_APPLICATION_RESPONSE = "64296E274F10A0000007810101000A0000175F96B61D7A0593030000248A01007F660802020105020201029000";
	private static final String GET_NEXT_DATA_RESPONSE = "A26176426131617058F88358B1A663616C6765455332353663696964623130636B69646B31303A3230323330323133636D69766136636E6266703230323330363136543131303233365A6374706BA4636B74796245436363727665502D3235366178782B67524531454B772D63475F37415543306835372D54355759416E51634457597275374A776D4C476756666F6179782B706B516B6A56636832543264615F582D4B5368735141515A306A47485A483179775A47546456646236645141A05840A5D45B265A806B649F19432F05F91FAB5854AEAFCFC1B75A63072B88F2EB35BA5A7A3B53B5FC71A3C3DCC7727E9C8C9845F7DEF2756179D54D111E46E58C46039000";
	private static final String SIGNATURE_RESPONSE = "DCC5F055C2B689A3D5FBAE8ABB9892FF6B0228D05AAA69BBA435324F1E9A6D900C2B6F8DC7D43DD2D9DF47847C7ADF786E99474102E2EA1E19EDF0177221FE349000";

	// the signature of the genuine card with a bit changed, as from a card which does not have the private key
	private static final String OTHER_SIGNATURE_RESPONSE = SIGNATURE_RESPONSE.replace("DCC5", "DCC6");
	// The other cards are emulated cards, whose certificates are issued by this issuer, with the issuer id and key id of the genuine card. The verifier
	// has its key.
	private static EmulatedMts7CardIssuer issuer;
	private static ParticipantPublicKeys issuerKeys;

	@BeforeAll
	public static void createIssuer() throws Exception {
		issuer = EmulatedMts7CardIssuer.ec(10, "10:20230213");
		issuerKeys = ParticipantPublicKeys.newBuilder()
				.withParticipant(issuer.toParticipantMetadata())
				.build();
	}

	@Test
	public void testHelpersCanBeSharedWithOtherFactories() throws Exception {
		IccPublicKeyFactory iccPublicKeyFactory = new IccPublicKeyFactory();
		Mts7CardEnricher enricher = new Mts7CardEnricher();
		CBORMapper cborMapper = new CBORMapper();
		ThumbprintFactory thumbprintFactory = new ThumbprintFactory(null);

		VerifyMts7CardFactory factory = VerifyMts7CardFactory.newBuilder()
				.withParticipantPublicKeys(ParticipantPublicKeys.newBuilder().build())
				.withIccPublicKeyFactory(iccPublicKeyFactory)
				.withEnricher(enricher)
				.withCborMapper(cborMapper)
				.withThumbprintFactory(thumbprintFactory)
				.withRevokedCards(RevokedCards.notChecked())
				.build();

		assertSame(iccPublicKeyFactory, factory.getIccPublicKeyFactory());
		assertSame(enricher, factory.getEnricher());
		assertSame(cborMapper, factory.getCborMapper());
		assertSame(thumbprintFactory, factory.getThumbprintFactory());
	}

	@Test
	public void testBuilderCreatesTheHelpersWithTheProvider() throws Exception {
		Provider provider = Security.getProvider("SUN");

		VerifyMts7CardFactory factory = VerifyMts7CardFactory.newBuilder()
				.withParticipantPublicKeys(ParticipantPublicKeys.newBuilder().build())
				.withProvider(provider)
				.withRevokedCards(RevokedCards.notChecked())
				.build();

		assertSame(provider, factory.getIccPublicKeyFactory().getProvider());
	}

	@Test
	public void testBuilderDoesNotTrustUnknownRootKeysByDefault() throws Exception {
		VerifyMts7CardFactory factory = VerifyMts7CardFactory.newBuilder()
				.withParticipantPublicKeys(ParticipantPublicKeys.newBuilder().build())
				.withRevokedCards(RevokedCards.notChecked())
				.build();

		assertFalse(factory.isTrustUnknownRootKeys());
	}

	@Test
	public void testBuilderWithoutIssuerKeysIsRejected() {
		VerifyMts7CardFactory.Builder builder = VerifyMts7CardFactory.newBuilder().withRevokedCards(RevokedCards.notChecked());

		assertThrows(IllegalStateException.class, () -> builder.build());
	}

	@Test
	public void testRevokedCardsMustBeGiven() throws Exception {
		VerifyMts7CardFactory.Builder builder = VerifyMts7CardFactory.newBuilder().withParticipantPublicKeys(ParticipantPublicKeys.newBuilder().build());

		assertThrows(IllegalStateException.class, () -> builder.build());
		assertThrows(NullPointerException.class, () -> new VerifyMts7CardFactory(ParticipantPublicKeys.newBuilder().build(), null));
		assertThrows(NullPointerException.class, () -> new VerifyKeyPairMts7CardFactory(null));

		assertNotNull(builder.withRevokedCards(RevokedCards.notChecked()).build());
	}

	@Test
	public void testGenuineCard() throws Exception {

		ObjectMapper mapper = new ObjectMapper();

		InputStream is = getClass().getResourceAsStream("/participantMetadata.json");

		List<ParticipantMetadata> participantMetadata = Arrays.asList(mapper.readValue(is, ParticipantMetadata[].class));
		assertFalse(participantMetadata.isEmpty());

		ParticipantPublicKeys participantPublicKeys = ParticipantPublicKeys.newBuilder()
				.withParticipants(participantMetadata)
				.build();

		byte[] challenge = ByteArrayHexStringConverter.hexStringToByteArray("0000000000000000000000000000000000000000000000000000000000000000");
		byte[] selectApplicationResponse = ByteArrayHexStringConverter
				.hexStringToByteArray("64296E274F10A0000007810101000A0000175F96B61D7A0593030000248A01007F660802020105020201029000");
		byte[] getNextDataResponse = ByteArrayHexStringConverter.hexStringToByteArray(
				"A26176426131617058F88358B1A663616C6765455332353663696964623130636B69646B31303A3230323330323133636D69766136636E6266703230323330363136543131303233365A6374706BA4636B74796245436363727665502D3235366178782B67524531454B772D63475F37415543306835372D54355759416E51634457597275374A776D4C476756666F6179782B706B516B6A56636832543264615F582D4B5368735141515A306A47485A483179775A47546456646236645141A05840A5D45B265A806B649F19432F05F91FAB5854AEAFCFC1B75A63072B88F2EB35BA5A7A3B53B5FC71A3C3DCC7727E9C8C9845F7DEF2756179D54D111E46E58C46039000");
		byte[] signatureResponse = ByteArrayHexStringConverter.hexStringToByteArray(
				"DCC5F055C2B689A3D5FBAE8ABB9892FF6B0228D05AAA69BBA435324F1E9A6D900C2B6F8DC7D43DD2D9DF47847C7ADF786E99474102E2EA1E19EDF0177221FE349000");

		VerifyMts7CardFactory factory = new VerifyMts7CardFactory(participantPublicKeys, RevokedCards.notChecked());

		Mts7ApduPayloads binaryCard = new Mts7ApduPayloads();
		binaryCard.setSelectApplicationOutput(fromResponseApdu(selectApplicationResponse));
		binaryCard.setGetDataOutput(fromResponseApdu(getNextDataResponse));
		binaryCard.setInternalAuthenticateInput(challenge);
		binaryCard.setInternalAuthenticateOutput(fromResponseApdu(signatureResponse));

		Mts7Card card = factory.create(binaryCard);

		assertThat(card).isVerified();

		assertEquals("0000175F96B61D", ByteArrayHexStringConverter.toHexString(card.getSerial()));
	}

	@Test
	public void testMissingSignatureIsReportedWithItsOwnReaderProblem() throws Exception {
		VerifyMts7CardFactory factory = new VerifyMts7CardFactory(issuerKeys, RevokedCards.notChecked());

		// the rest of the select application response is missing too, but that is not why the payloads cannot be checked at door 3
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		Mts7ApduPayloads payloads = new Mts7ApduPayloadsFactory().createCard(card.read());
		payloads.setInternalAuthenticateOutput(null);
		InsufficientCardCommandsException select = new InsufficientCardCommandsException(new byte[] { 0x00, (byte) 0xA4, 0x04, 0x00 },
				new byte[] { 0x61, 0x10 });
		InsufficientCardCommandsException signature = new InsufficientCardCommandsException(new byte[] { 0x00, (byte) 0x88, 0x00, 0x00 },
				new byte[] { 0x6C, 0x40 });
		payloads.setSelectApplicationProblem(select);
		payloads.setInternalAuthenticateProblem(signature);

		assertSame(signature, assertThrows(InsufficientCardCommandsException.class, () -> factory.create(payloads)));

		// and if it is not known why the signature is missing, the problem of another response is not reported for it
		payloads.setInternalAuthenticateProblem(null);
		assertThrows(MissingCardCommandsException.class, () -> factory.create(payloads));
	}

	@Test
	public void testCardWhichWasNotCompletelyReadIsToBlameForWhatWasRead() throws Exception {
		VerifyMts7CardFactory factory = new VerifyMts7CardFactory(issuerKeys, RevokedCards.notChecked());
		VerifyKeyPairMts7CardFactory keyPairFactory = new VerifyKeyPairMts7CardFactory(RevokedCards.notChecked());

		// application-related data without an application identifier, whatever else the card would have returned
		byte[] withoutApplicationIdentifier = new ApplicationRelatedDataBuilder()
				.withLifecycleStatus(0x00)
				.build();
		// not well-formed, which GET DATA of the application-related data could make up for, if the reader had got that far
		byte[] malformed = ByteArrayHexStringConverter.hexStringToByteArray("640080");

		// a valid card which was read, for what a reader has when it did not get all of it
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		Mts7ApduPayloads read = new Mts7ApduPayloadsFactory().createCard(card.read());

		// the card was read up to its signature: the select application response and the MTB
		Mts7ApduPayloads withoutSignature = new Mts7ApduPayloads();
		withoutSignature.setSelectApplicationOutput(read.getSelectApplicationOutput());
		withoutSignature.setGetDataOutput(read.getGetDataOutput());
		withoutSignature.setInternalAuthenticateInput(read.getInternalAuthenticateInput());

		// the card was read up to its MTB: the select application response only
		Mts7ApduPayloads withoutMobileTicketBundle = new Mts7ApduPayloads();
		withoutMobileTicketBundle.setSelectApplicationOutput(read.getSelectApplicationOutput());
		withoutMobileTicketBundle.setInternalAuthenticateInput(read.getInternalAuthenticateInput());

		// nothing which shows that the card is not valid
		assertThrows(MissingCardCommandsException.class, () -> factory.create(withoutSignature));
		assertThrows(MissingCardCommandsException.class, () -> factory.create(withoutMobileTicketBundle));

		// after GET (NEXT) DATA of the MTB, nothing more of the application-related data would have come, so a select application response which is
		// not well-formed is the fault of the card. Before it, the reader may not have asked yet.
		withoutSignature.setSelectApplicationOutput(malformed);
		assertThrows(InvalidCardMts7Exception.class, () -> factory.create(withoutSignature));
		assertThrows(InvalidCardMts7Exception.class, () -> keyPairFactory.create(withoutSignature));

		withoutMobileTicketBundle.setSelectApplicationOutput(malformed);
		assertThrows(MissingCardCommandsException.class, () -> factory.create(withoutMobileTicketBundle));
		assertThrows(MissingCardCommandsException.class, () -> keyPairFactory.create(withoutMobileTicketBundle));

		// application-related data without an application identifier is the fault of the card, however far it was read: in the select application
		// response, or from GET DATA of the application-related data
		for (Mts7ApduPayloads payloads : Arrays.asList(withoutSignature, withoutMobileTicketBundle)) {
			payloads.setSelectApplicationOutput(withoutApplicationIdentifier);
			assertThrows(InvalidCardMts7Exception.class, () -> factory.create(payloads));
			assertThrows(InvalidCardMts7Exception.class, () -> keyPairFactory.create(payloads));

			payloads.setSelectApplicationOutput(new byte[0]);
			payloads.setApplicationRelatedDataOutput(withoutApplicationIdentifier);
			assertThrows(InvalidCardMts7Exception.class, () -> factory.create(payloads));
			assertThrows(InvalidCardMts7Exception.class, () -> keyPairFactory.create(payloads));
		}
	}

	@Test
	public void testNoCardIsInvalidBeforeTheFirstParticipantMetadataIsLoaded() throws Exception {
		UpdatableVerifyMts7CardFactorySupplier supplier = new UpdatableVerifyMts7CardFactorySupplier(null, RevokedCards.notChecked());

		// there are no issuer keys yet, which is a problem with the verifier, although the policy blames the card by default
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		Mts7ApduExchanges exchanges = card.read();
		OutdatedIssuerKeysException e = assertThrows(OutdatedIssuerKeysException.class,
				() -> supplier.getVerifyMts7CardFactory().create(exchanges));
		assertEquals(10, e.getIssuerId());

		// once a set has been loaded, the policy decides
		List<ParticipantMetadata> participants = Arrays.asList(EmulatedMts7CardIssuer.ec(11, "11:1").toParticipantMetadata());
		supplier.update(new VerifiedParticipantMetadata(participants, null, Collections.emptyList()), null);
		Mts7ApduExchanges otherExchanges = EmulatedMts7Card.newBuilder(issuer).build().read();
		assertThrows(UnknownIssuerKeyInvalidCardMts7Exception.class, () -> supplier.getVerifyMts7CardFactory().create(otherExchanges));
	}

	@Test
	public void testUnknownRootKeyWithOutdatedKeysIsNotInvalidCard() throws Exception {
		// the policy decides that our keys may be out of date: a problem with the verifier
		VerifyMts7CardFactory factory = VerifyMts7CardFactory.newBuilder()
				.withParticipantPublicKeys(ParticipantPublicKeys.newBuilder().build())
				.withUnknownIssuerKeyPolicy(UnknownIssuerKeyPolicy.blameKeys())
				.withRevokedCards(RevokedCards.notChecked())
				.build();

		Mts7ApduExchanges exchanges = EmulatedMts7Card.newBuilder(issuer).build().read();
		OutdatedIssuerKeysException e = assertThrows(OutdatedIssuerKeysException.class, () -> factory.create(exchanges));
		assertEquals(10, e.getIssuerId());
		assertEquals("10:20230213", e.getKeyId());
	}

	@Test
	public void testUnknownRootKeyWithoutAnyKeysIsNotInvalidCardByDefault() throws Exception {
		// no keys are loaded at all, so the verifier cannot tell anything about any card: a problem with the verifier
		VerifyMts7CardFactory factory = new VerifyMts7CardFactory(ParticipantPublicKeys.newBuilder().build(), RevokedCards.notChecked());

		assertFalse(factory.isTrustUnknownRootKeys());
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		Mts7ApduExchanges exchanges = card.read();
		OutdatedIssuerKeysException e = assertThrows(OutdatedIssuerKeysException.class, () -> factory.create(exchanges));
		assertEquals(10, e.getIssuerId());
		assertEquals("10:20230213", e.getKeyId());

		// unless the policy says that the keys are complete
		VerifyMts7CardFactory sure = VerifyMts7CardFactory.newBuilder()
				.withParticipantPublicKeys(ParticipantPublicKeys.newBuilder().build())
				.withUnknownIssuerKeyPolicy(UnknownIssuerKeyPolicy.blameCard())
				.withRevokedCards(RevokedCards.notChecked())
				.build();
		Mts7ApduExchanges otherExchanges = EmulatedMts7Card.newBuilder(issuer).build().read();
		assertThrows(UnknownIssuerKeyInvalidCardMts7Exception.class, () -> sure.create(otherExchanges));
	}

	@Test
	public void testUnknownRootKeyIsRejectedByDefault() throws Exception {
		// keys are loaded, but not the issuer key of the card
		ParticipantMetadata eleven = EmulatedMts7CardIssuer.ec(11, "11:1").toParticipantMetadata();
		VerifyMts7CardFactory factory = new VerifyMts7CardFactory(ParticipantPublicKeys.newBuilder()
				.withParticipant(eleven)
				.build(), RevokedCards.notChecked());

		assertFalse(factory.isTrustUnknownRootKeys());
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		Mts7ApduExchanges exchanges = card.read();
		UnknownIssuerKeyInvalidCardMts7Exception e = assertThrows(UnknownIssuerKeyInvalidCardMts7Exception.class,
				() -> factory.create(exchanges));
		assertEquals(10, e.getIssuerId());
		assertEquals("10:20230213", e.getKeyId());
	}

	@Test
	public void testUnknownRootKeyIsTrustedWithOption() throws Exception {
		VerifyMts7CardFactory factory = VerifyMts7CardFactory.newBuilder()
				.withParticipantPublicKeys(ParticipantPublicKeys.newBuilder().build())
				.withTrustUnknownRootKeys(true)
				.withRevokedCards(RevokedCards.notChecked())
				.build();

		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withSerial(0x175F96B61DL)
				.build();
		Mts7ApduExchanges exchanges = card.read();
		Mts7Card verified = factory.create(exchanges);

		assertTrue(factory.isTrustUnknownRootKeys());
		assertThat(verified).isVerifiedWithoutTrustChain();
		assertTrue(verified.hasThumbprint());
		assertArrayEquals(card.getResources().getThumbprint(), verified.getThumbprint());
		assertEquals("0000175F96B61D", ByteArrayHexStringConverter.toHexString(verified.getSerial()));
	}

	@Test
	public void testUnknownRootKeyWithoutPrivateKeyIsRejectedWithOption() throws Exception {
		VerifyMts7CardFactory factory = VerifyMts7CardFactory.newBuilder()
				.withParticipantPublicKeys(ParticipantPublicKeys.newBuilder().build())
				.withTrustUnknownRootKeys(true)
				.withRevokedCards(RevokedCards.notChecked())
				.build();

		// the certificate of a valid card, without its private key
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withInternalAuthenticate(authenticate -> authenticate.cloned())
				.build();
		Mts7ApduExchanges exchanges = card.read();
		assertThrows(KeyPairInvalidCardMts7Exception.class, () -> factory.create(exchanges));
	}

	@Test
	public void testKnownRootKeyIsVerifiedWithOption() throws Exception {
		VerifyMts7CardFactory factory = VerifyMts7CardFactory.newBuilder()
				.withParticipantPublicKeys(issuerKeys)
				.withTrustUnknownRootKeys(true)
				.withRevokedCards(RevokedCards.notChecked())
				.build();

		Mts7ApduExchanges exchanges = EmulatedMts7Card.newBuilder(issuer).build().read();
		Mts7Card verified = factory.create(exchanges);

		assertThat(verified).isVerified();
	}

	@Test
	public void testCardNotSignedByKnownRootKeyIsRejectedWithOption() throws Exception {
		// the root key of the card is known, but it is another key than the one which signed the card certificate
		ParticipantMetadata otherKey = issuer.impostor().toParticipantMetadata();
		ParticipantPublicKeys keys = ParticipantPublicKeys.newBuilder()
				.withParticipant(otherKey)
				.build();
		VerifyMts7CardFactory factory = VerifyMts7CardFactory.newBuilder()
				.withParticipantPublicKeys(keys)
				.withTrustUnknownRootKeys(true)
				.withRevokedCards(RevokedCards.notChecked())
				.build();

		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		Mts7ApduExchanges exchanges = card.read();
		TrustChainInvalidCardMts7Exception e = assertThrows(TrustChainInvalidCardMts7Exception.class, () -> factory.create(exchanges));

		// the key is known, so the issuer signature is not valid
		assertFalse(e instanceof UnknownIssuerKeyInvalidCardMts7Exception);
	}

	@Test
	public void testCardWithoutPrivateKeyIsRejectedWithOption() throws Exception {
		VerifyMts7CardFactory factory = VerifyMts7CardFactory.newBuilder()
				.withParticipantPublicKeys(issuerKeys)
				.withTrustUnknownRootKeys(true)
				.withRevokedCards(RevokedCards.notChecked())
				.build();

		// the certificate of a valid card, without its private key
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withInternalAuthenticate(authenticate -> authenticate.cloned())
				.build();
		Mts7ApduExchanges exchanges = card.read();
		assertThrows(KeyPairInvalidCardMts7Exception.class, () -> factory.create(exchanges));
	}

	@Test
	public void testKnownUnsupportedRootKeyIsNotInvalidCard() throws Exception {
		// a problem with the verifier, also with the option: the key is known, so it is not an unknown key, and the card is not to blame
		VerifyMts7CardFactory factory = VerifyMts7CardFactory.newBuilder()
				.withParticipantPublicKeys(unsupportedRootKey())
				.withTrustUnknownRootKeys(true)
				.withRevokedCards(RevokedCards.notChecked())
				.build();

		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		Mts7ApduExchanges exchanges = card.read();
		UnableToConstructIssuerKeyException e = assertThrows(UnableToConstructIssuerKeyException.class, () -> factory.create(exchanges));

		assertTrue(e.getMessage().contains("not supported"), e.getMessage());
	}

	@Test
	public void testVerifiedParticipantMetadataJws() throws Exception {
		// from the signed participant metadata to a verified card
		VerifiedParticipantMetadataFactory metadataFactory = new VerifiedParticipantMetadataFactory(new ParticipantMetadataJwsParser(),
				new ParticipantMetadataJwsVerifier(JWKSet.parse(read("/samtrafiken-prod.json"))));

		// the signatures are valid from 2026-11-18T10:03:02Z until 2026-11-25T10:03:02Z
		VerifiedParticipantMetadata verified = metadataFactory.create(read("/participantMetadataJws.json"),
				Instant.parse("2026-11-20T00:00:00Z").toEpochMilli());

		ParticipantPublicKeys keys = ParticipantPublicKeys.newBuilder()
				.withParticipants(verified.getParticipantMetadata())
				.build();
		assertTrue(keys.hasIssuerPublicKey(10L, "10:20230213"));

		Mts7Card card = new VerifyMts7CardFactory(keys, RevokedCards.notChecked()).create(genuineCard(SIGNATURE_RESPONSE));

		assertThat(card).isVerified();
		assertEquals("0000175F96B61D", ByteArrayHexStringConverter.toHexString(card.getSerial()));

		assertThrows(KeyPairInvalidCardMts7Exception.class,
				() -> new VerifyMts7CardFactory(keys, RevokedCards.notChecked()).create(genuineCard(OTHER_SIGNATURE_RESPONSE)));
	}

	@Test
	public void testAlgorithmNotInTheSpecificationIsBlamedOnTheCardBeforeTheIssuerKey() throws Exception {
		// the issuer key of the card is known but cannot be used (the verifier), but the card is not as in the specification, so it is to blame
		IssuerSignatureFactory broken = new IssuerSignatureFactory() {
			@Override
			public IssuerPublicKey createIssuerPublicKey(long pid, MtbJwkPublic jwkPublic) throws UnableToConstructIssuerKeyException {
				throw new UnableToConstructIssuerKeyException("Broken");
			}
		};
		for (ParticipantPublicKeys keys : new ParticipantPublicKeys[] { unsupportedRootKey(), rootKey(broken) }) {
			VerifyMts7CardFactory factory = new VerifyMts7CardFactory(keys, RevokedCards.notChecked());

			EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
					.withAlgorithm("HS256")
					.build();
			Mts7ApduExchanges exchanges = card.read();
			InvalidCardMts7Exception e = assertThrows(InvalidCardMts7Exception.class,
					() -> factory.create(exchanges));
			assertEquals(InvalidCardMts7Exception.class, e.getClass());
			assertEquals("Issuer signature algorithm HS256 is not ES256 or RS256", e.getMessage());

			// as in the specification, so the problem is with the verifier
			Mts7ApduExchanges otherExchanges = EmulatedMts7Card.newBuilder(issuer).build().read();
			assertThrows(UnableToConstructIssuerKeyException.class, () -> factory.create(otherExchanges));
		}
	}

	@Test
	public void testMajorVersionWhichIsMissingOrNotSupportedIsInvalidCard() throws Exception {
		// the major version (v) is next to the Issuer Signed Ticket Bundle (p) in the MTB Container, so the issuer signature does not protect it
		for (String majorVersion : new String[] { "2", null }) {
			Mts7ApduExchanges exchanges = EmulatedMts7Card.newBuilder(issuer)
					.withMajorVersion(majorVersion)
					.build()
					.read();

			InvalidCardMts7Exception e = assertThrows(InvalidCardMts7Exception.class,
					() -> new VerifyMts7CardFactory(ParticipantPublicKeys.newBuilder().build(), RevokedCards.notChecked()).create(exchanges),
							String.valueOf(majorVersion));
			assertTrue(e.getMessage().contains("ajor version"), e.getMessage());
		}
	}

	@Test
	public void testElementEncodingWhichCannotBeReproducedIsInvalidCard() throws Exception {
		// the data which the issuer signed is not known, so the card cannot be verified. CBOR allows the encoding, but anyone can encode a certificate
		// like that, so the card is to blame, and not the verifier
		VerifyMts7CardFactory factory = new VerifyMts7CardFactory(ParticipantPublicKeys.newBuilder().build(), RevokedCards.notChecked());

		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withLongerElementLengthEncoding()
				.build();
		Mts7ApduExchanges exchanges = card.read();
		UnsupportedElementEncodingMts7Exception e = assertThrows(UnsupportedElementEncodingMts7Exception.class,
				() -> factory.create(exchanges));
		assertInstanceOf(UnsupportedElementEncodingException.class, e.getCause());
		assertInstanceOf(InvalidCardMts7Exception.class, e);
	}

	@Test
	public void testIssuerKeyWhichCannotBeCreatedIsNotInvalidCard() throws Exception {
		// a problem with the verifier: the root key of the card is among the issuer keys, but it cannot be created
		ParticipantPublicKeys keys = rootKey(new IssuerSignatureFactory() {
			@Override
			public IssuerPublicKey createIssuerPublicKey(long pid, MtbJwkPublic jwkPublic) throws UnableToConstructIssuerKeyException {
				throw new UnableToConstructIssuerKeyException("Broken");
			}
		});
		VerifyMts7CardFactory factory = VerifyMts7CardFactory.newBuilder()
				.withParticipantPublicKeys(keys)
				.withTrustUnknownRootKeys(true)
				.withRevokedCards(RevokedCards.notChecked())
				.build();

		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		Mts7ApduExchanges exchanges = card.read();
		assertThrows(UnableToConstructIssuerKeyException.class, () -> factory.create(exchanges));
	}

	@Test
	public void testUnavailableSignatureAlgorithmIsNotInvalidCard() throws Exception {
		// a problem with the verifier: the security provider does not have the signature algorithm of the card
		Provider empty = new Provider("Empty", "1.0", "Without algorithms") {
			private static final long serialVersionUID = 1L;
		};
		VerifyMts7CardFactory factory = VerifyMts7CardFactory.newBuilder()
				.withParticipantPublicKeys(issuerKeys)
				.withIccPublicKeyFactory(new IccPublicKeyFactory(empty))
				.withThumbprintFactory(new ThumbprintFactory(null))
				.withRevokedCards(RevokedCards.notChecked())
				.build();

		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		Mts7ApduExchanges exchanges = card.read();
		assertThrows(NoSuchAlgorithmMts7Exception.class, () -> factory.create(exchanges));
	}

	@Test
	public void testMalformedMobileTicketBundleIsInvalidCard() throws Exception {
		VerifyMts7CardFactory factory = new VerifyMts7CardFactory(issuerKeys, RevokedCards.notChecked());

		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		Mts7ApduPayloads payloads = new Mts7ApduPayloadsFactory().createCard(card.read());
		payloads.setGetDataOutput(new byte[] { 0x01, 0x02, 0x03 });

		InvalidCardMts7Exception e = assertThrows(InvalidCardMts7Exception.class, () -> factory.create(payloads));

		assertFalse(e instanceof KeyPairInvalidCardMts7Exception);
		assertInstanceOf(IOException.class, e.getCause());
	}

	// the root key of the card is among the issuer keys, but its type is not supported
	private static ParticipantPublicKeys unsupportedRootKey() throws Exception {
		return rootKey(new IssuerSignatureFactory() {
			@Override
			public IssuerPublicKey createIssuerPublicKey(long pid, MtbJwkPublic jwkPublic) {
				return null;
			}
		});
	}

	// the root key of the card is among the issuer keys, and is created by the factory
	private static ParticipantPublicKeys rootKey(IssuerSignatureFactory factory) {
		Map<String, ParticipantPublicKeys.IssuerKey> keys = new HashMap<>();
		keys.put("10:20230213", new ParticipantPublicKeys.IssuerKey(new MtbJwkPublic().kty("EC").kid("10:20230213")));

		Map<Long, ParticipantPublicKeys.Issuer> issuers = new HashMap<>();
		issuers.put(10L, new ParticipantPublicKeys.Issuer("Ten", 10L, keys, factory));

		return new ParticipantPublicKeys(issuers);
	}

	private String read(String resource) throws Exception {
		try (InputStream is = getClass().getResourceAsStream(resource)) {
			return new String(is.readAllBytes(), StandardCharsets.UTF_8);
		}
	}

	/**
	 * @return the payloads of the genuine card, with a signature
	 */

	private Mts7ApduPayloads genuineCard(String signatureResponse) {
		Mts7ApduPayloads card = new Mts7ApduPayloads();
		card.setSelectApplicationOutput(fromResponseApdu(ByteArrayHexStringConverter.hexStringToByteArray(SELECT_APPLICATION_RESPONSE)));
		card.setGetDataOutput(fromResponseApdu(ByteArrayHexStringConverter.hexStringToByteArray(GET_NEXT_DATA_RESPONSE)));
		card.setInternalAuthenticateInput(new byte[32]);
		card.setInternalAuthenticateOutput(fromResponseApdu(ByteArrayHexStringConverter.hexStringToByteArray(signatureResponse)));
		return card;
	}

	public byte[] fromResponseApdu(byte[] response) {
		byte[] payload = new byte[response.length - 2];
		System.arraycopy(response, 0, payload, 0, payload.length);
		return payload;
	}

	@Test
	public void testIssuerSignatureAlgorithmWhichIsNotInTheSpecificationIsRejectedWithOption() throws Exception {
		// the card has the private key, and its root key is unknown, but MTS1 requires alg, the algorithm of the issuer signature, and has two
		VerifyMts7CardFactory factory = VerifyMts7CardFactory.newBuilder()
				.withParticipantPublicKeys(ParticipantPublicKeys.newBuilder().build())
				.withTrustUnknownRootKeys(true)
				.withRevokedCards(RevokedCards.notChecked())
				.build();

		// an algorithm which is not in MTS1
		Mts7ApduExchanges otherAlgorithmPayloads = EmulatedMts7Card.newBuilder(issuer)
				.withAlgorithm("ES384")
				.build()
				.read();
		assertThrows(InvalidCardMts7Exception.class, () -> factory.create(otherAlgorithmPayloads));

		// no algorithm
		Mts7ApduExchanges noAlgorithmPayloads = EmulatedMts7Card.newBuilder(issuer)
				.withoutAlgorithm()
				.build()
				.read();
		assertThrows(InvalidCardMts7Exception.class, () -> factory.create(noAlgorithmPayloads));
	}

}
