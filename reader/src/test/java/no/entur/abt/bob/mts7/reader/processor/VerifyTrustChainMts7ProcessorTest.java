package no.entur.abt.bob.mts7.reader.processor;

import static no.entur.abt.bob.mts7.emulator.assertions.Mts7CardAssertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.security.Provider;
import java.util.HashMap;
import java.util.Arrays;
import java.util.Map;
import java.util.concurrent.ExecutionException;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;


import com.fasterxml.jackson.dataformat.cbor.databind.CBORMapper;

import no.entur.abt.bob.api.pm.model.MtbJwkPublic;
import no.entur.abt.bob.api.pm.model.ParticipantMetadata;
import no.entur.abt.bob.mts7.api.Mts7Card;
import no.entur.abt.bob.mts7.api.apdu.CommandAPDU;
import no.entur.abt.bob.mts7.api.exception.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter;
import no.entur.abt.bob.mts7.core.Mts7CardEnricher;
import no.entur.abt.bob.mts7.core.RevokedCards;
import no.entur.abt.bob.mts7.core.UnknownIssuerKeyPolicy;
import no.entur.abt.bob.mts7.core.exception.KeyPairInvalidCardMts7Exception;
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
import no.entur.abt.bob.mts7.emulator.EmulatedMts7Card;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7CardIssuer;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7CardResources;
import no.entur.abt.bob.mts7.reader.AbstractTest;
import no.entur.abt.bob.mts7.reader.EmulatedMts7CardVerifiers;

/**
 * The processor which verifies the trust chain (door 2) and the key pair (door 3) of a card while it is read.
 * <p>
 * One card is a real one, from a recording. The others are emulated cards, which are read with a challenge which is random, so that what a card does is said
 * by name.
 */

public class VerifyTrustChainMts7ProcessorTest extends AbstractTest {

	// the responses of a genuine card (with status words), the challenge being 32 zero bytes; its issuer is participant 10, key 10:20230213
	private static final String SELECT_APPLICATION_RESPONSE = "64296E274F10A0000007810101000A0000175F96B61D7A0593030000248A01007F660802020105020201029000";

	private static final String GET_NEXT_DATA_RESPONSE = "A26176426131617058F88358B1A663616C6765455332353663696964623130636B69646B31303A3230323330323133636D69766136636E6266703230323330363136543131303233365A6374706BA4636B74796245436363727665502D3235366178782B67524531454B772D63475F37415543306835372D54355759416E51634457597275374A776D4C476756666F6179782B706B516B6A56636832543264615F582D4B5368735141515A306A47485A483179775A47546456646236645141A05840A5D45B265A806B649F19432F05F91FAB5854AEAFCFC1B75A63072B88F2EB35BA5A7A3B53B5FC71A3C3DCC7727E9C8C9845F7DEF2756179D54D111E46E58C46039000";

	private static final String SIGNATURE_RESPONSE = "DCC5F055C2B689A3D5FBAE8ABB9892FF6B0228D05AAA69BBA435324F1E9A6D900C2B6F8DC7D43DD2D9DF47847C7ADF786E99474102E2EA1E19EDF0177221FE349000";

	// The other cards are emulated cards, whose certificates are issued by this issuer, with the issuer id and key id of the genuine card. The verifier
	// has its key.
	private static EmulatedMts7CardIssuer issuer;

	private static ParticipantPublicKeys issuerKeys;

	private VerifyTrustChainMts7ProcessorFactory processorFactory;

	@BeforeAll
	public static void createIssuer() throws Exception {
		issuer = EmulatedMts7CardIssuer.ec(10, "10:20230213");
		issuerKeys = ParticipantPublicKeys.newBuilder()
				.withParticipant(issuer.toParticipantMetadata())
				.build();
	}

	@BeforeEach
	public void setup() throws Exception {
		super.setup();
		this.processorFactory = new VerifyTrustChainMts7ProcessorFactory(issuerKeys, executor, RevokedCards.notChecked());
	}

	@Test
	public void testBuilderWithoutIssuerKeysIsRejected() {
		VerifyTrustChainMts7ProcessorFactory.Builder builder = VerifyTrustChainMts7ProcessorFactory.newBuilder()
				.withExecutor(executor)
				.withRevokedCards(RevokedCards.notChecked());

		assertThrows(IllegalStateException.class, () -> builder.build());
	}

	@Test
	public void testBuilderWithoutExecutorIsRejected() {
		VerifyTrustChainMts7ProcessorFactory.Builder builder = VerifyTrustChainMts7ProcessorFactory.newBuilder()
				.withParticipantPublicKeys(issuerKeys)
				.withRevokedCards(RevokedCards.notChecked());

		assertThrows(IllegalStateException.class, () -> builder.build());
	}

	@Test
	public void testRevokedCardsMustBeGiven() {
		VerifyTrustChainMts7ProcessorFactory.Builder builder = VerifyTrustChainMts7ProcessorFactory.newBuilder()
				.withParticipantPublicKeys(issuerKeys)
				.withExecutor(executor);

		assertThrows(IllegalStateException.class, () -> builder.build());
		assertThrows(NullPointerException.class, () -> new VerifyTrustChainMts7ProcessorFactory(issuerKeys, executor, null));
		assertThrows(NullPointerException.class, () -> new VerifyKeyPairMts7ProcessorFactory(executor, null));
	}

	@Test
	public void testProcessorFactoryExposesSharedHelpers() throws Exception {
		IccPublicKeyFactory iccFactory = new IccPublicKeyFactory();
		Mts7CardEnricher enricher = new Mts7CardEnricher();
		CBORMapper cborMapper = new CBORMapper();
		ThumbprintFactory thumbprintFactory = new ThumbprintFactory(null);

		VerifyTrustChainMts7ProcessorFactory trustChainFactory = VerifyTrustChainMts7ProcessorFactory.newBuilder()
				.withParticipantPublicKeys(issuerKeys)
				.withIccPublicKeyFactory(iccFactory)
				.withEnricher(enricher)
				.withCborMapper(cborMapper)
				.withThumbprintFactory(thumbprintFactory)
				.withExecutor(executor)
				.withRevokedCards(RevokedCards.notChecked())
				.build();

		assertSame(iccFactory, trustChainFactory.getIccPublicKeyFactory());
		assertSame(enricher, trustChainFactory.getEnricher());
		assertSame(cborMapper, trustChainFactory.getCborMapper());
		assertSame(thumbprintFactory, trustChainFactory.getThumbprintFactory());
		assertNotNull(trustChainFactory.getVerifier());

		VerifyKeyPairMts7ProcessorFactory keyPairFactory =
				new VerifyKeyPairMts7ProcessorFactory(iccFactory, enricher, cborMapper, thumbprintFactory, executor, RevokedCards.notChecked());

		assertSame(iccFactory, keyPairFactory.getIccPublicKeyFactory());
		assertSame(enricher, keyPairFactory.getEnricher());
		assertSame(cborMapper, keyPairFactory.getCborMapper());
		assertSame(thumbprintFactory, keyPairFactory.getThumbprintFactory());
		assertNotNull(keyPairFactory.getVerifier());
	}

	@Test
	public void testBuilderDoesNotTrustUnknownRootKeysByDefault() throws Exception {
		VerifyTrustChainMts7ProcessorFactory factory = VerifyTrustChainMts7ProcessorFactory.newBuilder()
				.withParticipantPublicKeys(issuerKeys)
				.withExecutor(executor)
				.withRevokedCards(RevokedCards.notChecked())
				.build();

		assertFalse(factory.isTrustUnknownRootKeys());
	}

	@Test
	public void testGenuineCard() throws Exception {
		Mts7Processor processor = new VerifyTrustChainMts7ProcessorFactory(participantPublicKeys, executor, RevokedCards.notChecked()).create();

		byte[] selectApplicationResponse = ByteArrayHexStringConverter.hexStringToByteArray(SELECT_APPLICATION_RESPONSE);
		processor.onSelectApplication(selectApplicationResponse);

		byte[] getNextDataResponse = ByteArrayHexStringConverter.hexStringToByteArray(GET_NEXT_DATA_RESPONSE);
		processor.onGetDataResponseApdu(getNextDataResponse);

		byte[] challenge = ByteArrayHexStringConverter.hexStringToByteArray("0000000000000000000000000000000000000000000000000000000000000000");
		assertEquals(challenge.length, 32);
		CommandAPDU command = new CommandAPDU(0, 0, 0, 0, challenge);

		byte[] signatureResponse = ByteArrayHexStringConverter.hexStringToByteArray(SIGNATURE_RESPONSE);
		processor.onInternalAuthenticateApdu(command.getBytes(), signatureResponse);

		processor.run();

		Mts7Card card = processor.waitForVerify(0);

		assertThat(card).isVerified();

		assertEquals("0000175F96B61D", ByteArrayHexStringConverter.toHexString(card.getSerial()));
	}

	@Test
	public void testInvalidIssuerSignatureEC() throws Exception {
		byte[] garbage = new byte[64];
		Arrays.fill(garbage, (byte) 0x42);

		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withIssuerSignature(garbage)
				.build();
		assertThrows(TrustChainInvalidCardMts7Exception.class,
				() -> EmulatedMts7CardVerifiers.process(processorFactory.create(), card).waitForVerify(0), "Expected card not to be trusted");
	}

	@Test
	public void testUnknownRootKeyWithOutdatedKeysIsNotInvalidCard() throws Exception {
		// the policy decides that our keys may be out of date: a problem with the verifier
		VerifyTrustChainMts7ProcessorFactory factory = VerifyTrustChainMts7ProcessorFactory.newBuilder()
				.withParticipantPublicKeys(ParticipantPublicKeys.newBuilder().build())
				.withExecutor(executor)
				.withUnknownIssuerKeyPolicy(UnknownIssuerKeyPolicy.blameKeys())
				.withRevokedCards(RevokedCards.notChecked())
				.build();

		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		ExecutionException e = assertThrows(ExecutionException.class,
				() -> EmulatedMts7CardVerifiers.process(factory.create(), card).waitForVerify(0));
		OutdatedIssuerKeysException cause = assertInstanceOf(OutdatedIssuerKeysException.class, e.getCause());
		assertEquals(10, cause.getIssuerId());
	}

	@Test
	public void testUnknownRootKeyWithoutAnyKeysIsNotInvalidCardByDefault() throws Exception {
		// no keys are loaded at all, so the verifier cannot tell anything about any card: a problem with the verifier
		VerifyTrustChainMts7ProcessorFactory factory =
				new VerifyTrustChainMts7ProcessorFactory(ParticipantPublicKeys.newBuilder().build(), executor, RevokedCards.notChecked());

		assertFalse(factory.isTrustUnknownRootKeys());
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		ExecutionException e = assertThrows(ExecutionException.class,
				() -> EmulatedMts7CardVerifiers.process(factory.create(), card).waitForVerify(0));
		OutdatedIssuerKeysException cause = assertInstanceOf(OutdatedIssuerKeysException.class, e.getCause());
		assertEquals(10, cause.getIssuerId());

		// unless the policy says that the keys are complete
		VerifyTrustChainMts7ProcessorFactory sure = VerifyTrustChainMts7ProcessorFactory.newBuilder()
				.withParticipantPublicKeys(ParticipantPublicKeys.newBuilder().build())
				.withExecutor(executor)
				.withUnknownIssuerKeyPolicy(UnknownIssuerKeyPolicy.blameCard())
				.withRevokedCards(RevokedCards.notChecked())
				.build();
		EmulatedMts7Card otherCard = EmulatedMts7Card.newBuilder(issuer).build();
		assertThrows(UnknownIssuerKeyInvalidCardMts7Exception.class,
				() -> EmulatedMts7CardVerifiers.process(sure.create(), otherCard).waitForVerify(0));
	}

	@Test
	public void testUnknownRootKeyIsRejectedByDefault() throws Exception {
		// keys are loaded, but not the issuer key of the card
		ParticipantMetadata eleven = EmulatedMts7CardIssuer.ec(11, "11:1").toParticipantMetadata();
		VerifyTrustChainMts7ProcessorFactory factory = new VerifyTrustChainMts7ProcessorFactory(
				ParticipantPublicKeys.newBuilder()
						.withParticipant(eleven)
						.build(), executor, RevokedCards.notChecked());

		assertFalse(factory.isTrustUnknownRootKeys());
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		UnknownIssuerKeyInvalidCardMts7Exception e = assertThrows(UnknownIssuerKeyInvalidCardMts7Exception.class,
				() -> EmulatedMts7CardVerifiers.process(factory.create(), card).waitForVerify(0));
		assertEquals(10, e.getIssuerId());
		assertEquals("10:20230213", e.getKeyId());
	}

	@Test
	public void testUnknownRootKeyIsTrustedWithOption() throws Exception {
		VerifyTrustChainMts7ProcessorFactory factory = VerifyTrustChainMts7ProcessorFactory.newBuilder()
				.withParticipantPublicKeys(ParticipantPublicKeys.newBuilder().build())
				.withExecutor(executor)
				.withTrustUnknownRootKeys(true)
				.withRevokedCards(RevokedCards.notChecked())
				.build();

		EmulatedMts7CardResources resources = EmulatedMts7CardResources.newBuilder(issuer)
				.withSerial(0x175F96B61DL)
				.build();
		Mts7Card card = EmulatedMts7CardVerifiers.process(factory.create(), EmulatedMts7Card.newBuilder(resources).build()).waitForVerify(0);

		assertTrue(factory.isTrustUnknownRootKeys());
		assertThat(card).isVerifiedWithoutTrustChain();
		assertArrayEquals(resources.getThumbprint(), card.getThumbprint());
		assertEquals("0000175F96B61D", ByteArrayHexStringConverter.toHexString(card.getSerial()));
	}

	@Test
	public void testUnknownRootKeyWithoutPrivateKeyIsRejectedWithOption() throws Exception {
		VerifyTrustChainMts7ProcessorFactory factory = VerifyTrustChainMts7ProcessorFactory.newBuilder()
				.withParticipantPublicKeys(ParticipantPublicKeys.newBuilder().build())
				.withExecutor(executor)
				.withTrustUnknownRootKeys(true)
				.withRevokedCards(RevokedCards.notChecked())
				.build();

		// the certificate of a valid card, without its private key
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withInternalAuthenticate(authenticate -> authenticate.cloned())
				.build();
		assertThrows(KeyPairInvalidCardMts7Exception.class, () -> EmulatedMts7CardVerifiers.process(factory.create(), card).waitForVerify(0));
	}

	@Test
	public void testKnownRootKeyIsVerifiedWithOption() throws Exception {
		VerifyTrustChainMts7ProcessorFactory factory = VerifyTrustChainMts7ProcessorFactory.newBuilder()
				.withParticipantPublicKeys(issuerKeys)
				.withExecutor(executor)
				.withTrustUnknownRootKeys(true)
				.withRevokedCards(RevokedCards.notChecked())
				.build();

		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		Mts7Card verified = EmulatedMts7CardVerifiers.process(factory.create(), card).waitForVerify(0);

		assertThat(verified).isVerified();
	}

	@Test
	public void testInvalidIssuerSignatureIsRejectedWithOption() throws Exception {
		VerifyTrustChainMts7ProcessorFactory factory = VerifyTrustChainMts7ProcessorFactory.newBuilder()
				.withParticipantPublicKeys(issuerKeys)
				.withExecutor(executor)
				.withTrustUnknownRootKeys(true)
				.withRevokedCards(RevokedCards.notChecked())
				.build();
		byte[] garbage = new byte[64];
		Arrays.fill(garbage, (byte) 0x42);

		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withIssuerSignature(garbage)
				.build();
		TrustChainInvalidCardMts7Exception e = assertThrows(TrustChainInvalidCardMts7Exception.class,
				() -> EmulatedMts7CardVerifiers.process(factory.create(), card).waitForVerify(0));

		// the key is known, so the issuer signature is not valid
		assertFalse(e instanceof UnknownIssuerKeyInvalidCardMts7Exception);
	}

	@Test
	public void testKnownUnsupportedRootKeyIsNotInvalidCard() throws Exception {
		// a problem with the verifier, also with the option: the key is known, so it is not an unknown key, and the card is not to blame
		VerifyTrustChainMts7ProcessorFactory factory = VerifyTrustChainMts7ProcessorFactory.newBuilder()
				.withParticipantPublicKeys(unsupportedRootKey())
				.withExecutor(executor)
				.withTrustUnknownRootKeys(true)
				.withRevokedCards(RevokedCards.notChecked())
				.build();

		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		ExecutionException e = assertThrows(ExecutionException.class,
				() -> EmulatedMts7CardVerifiers.process(factory.create(), card).waitForVerify(0));

		assertInstanceOf(UnableToConstructIssuerKeyException.class, e.getCause());
		assertTrue(e.getCause().getMessage().contains("not supported"), e.getCause().getMessage());
	}

	@Test
	public void testMalformedMobileTicketBundleIsInvalidCard() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.response(new byte[] { 0x01, 0x02, 0x03, (byte) 0x90, 0x00 }))
				.build();
		InvalidCardMts7Exception e = assertThrows(InvalidCardMts7Exception.class,
				() -> EmulatedMts7CardVerifiers.process(processorFactory.create(), card).waitForVerify(0));

		assertFalse(e instanceof KeyPairInvalidCardMts7Exception);
		assertFalse(e instanceof TrustChainInvalidCardMts7Exception);
		assertInstanceOf(IOException.class, e.getCause());
	}

	@Test
	public void testIssuerKeyWhichCannotBeCreatedIsNotInvalidCard() throws Exception {
		// a problem with the verifier: the root key of the card is among the issuer keys, but it cannot be created
		VerifyTrustChainMts7ProcessorFactory factory = new VerifyTrustChainMts7ProcessorFactory(rootKey(new IssuerSignatureFactory() {
			@Override
			public IssuerPublicKey createIssuerPublicKey(long pid, MtbJwkPublic jwkPublic) throws UnableToConstructIssuerKeyException {
				throw new UnableToConstructIssuerKeyException("Broken");
			}
		}), executor, RevokedCards.notChecked());

		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		ExecutionException e = assertThrows(ExecutionException.class,
				() -> EmulatedMts7CardVerifiers.process(factory.create(), card).waitForVerify(0));

		assertInstanceOf(UnableToConstructIssuerKeyException.class, e.getCause());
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
			VerifyTrustChainMts7ProcessorFactory factory = new VerifyTrustChainMts7ProcessorFactory(keys, executor, RevokedCards.notChecked());

			EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
					.withAlgorithm("HS256")
					.build();
			InvalidCardMts7Exception e = assertThrows(InvalidCardMts7Exception.class,
					() -> EmulatedMts7CardVerifiers.process(factory.create(), card).waitForVerify(0));
			assertEquals(InvalidCardMts7Exception.class, e.getClass());
			assertEquals("Issuer signature algorithm HS256 is not ES256 or RS256", e.getMessage());

			// as in the specification, so the problem is with the verifier
			EmulatedMts7Card otherCard = EmulatedMts7Card.newBuilder(issuer).build();
			ExecutionException ours = assertThrows(ExecutionException.class,
					() -> EmulatedMts7CardVerifiers.process(factory.create(), otherCard).waitForVerify(0));
			assertInstanceOf(UnableToConstructIssuerKeyException.class, ours.getCause());
		}
	}

	@Test
	public void testUnavailableSignatureAlgorithmIsNotInvalidCard() throws Exception {
		// a problem with the verifier: the security provider does not have the signature algorithm of the card
		Provider empty = new Provider("Empty", "1.0", "Without algorithms") {
			private static final long serialVersionUID = 1L;
		};
		VerifyTrustChainMts7ProcessorFactory factory = VerifyTrustChainMts7ProcessorFactory.newBuilder()
				.withParticipantPublicKeys(issuerKeys)
				.withExecutor(executor)
				.withIccPublicKeyFactory(new IccPublicKeyFactory(empty))
				.withThumbprintFactory(new ThumbprintFactory(null))
				.withRevokedCards(RevokedCards.notChecked())
				.build();

		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		ExecutionException e = assertThrows(ExecutionException.class,
				() -> EmulatedMts7CardVerifiers.process(factory.create(), card).waitForVerify(0));

		assertInstanceOf(NoSuchAlgorithmMts7Exception.class, e.getCause());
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

	@Test
	public void testMajorVersionWhichIsMissingOrNotSupportedIsInvalidCard() throws Exception {
		// the major version (v) is next to the Issuer Signed Ticket Bundle (p) in the MTB Container, so the issuer signature does not protect it
		for (String majorVersion : new String[] { "2", null }) {
			EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
					.withMajorVersion(majorVersion)
					.build();
			InvalidCardMts7Exception e = assertThrows(InvalidCardMts7Exception.class,
					() -> EmulatedMts7CardVerifiers.process(processorFactory.create(), card).waitForVerify(0),
					String.valueOf(majorVersion));
			assertTrue(e.getMessage().contains("ajor version"), e.getMessage());
		}
	}

	@Test
	public void testElementEncodingWhichCannotBeReproducedIsInvalidCard() throws Exception {
		// anyone can encode a certificate like that, so the card is to blame, and not the verifier
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withLongerElementLengthEncoding()
				.build();
		UnsupportedElementEncodingMts7Exception e = assertThrows(UnsupportedElementEncodingMts7Exception.class,
				() -> EmulatedMts7CardVerifiers.process(processorFactory.create(), card).waitForVerify(0));

		assertInstanceOf(InvalidCardMts7Exception.class, e);
	}

	@Test
	public void testIssuerSignatureAlgorithmWhichIsNotInTheSpecificationIsRejectedWithOption() throws Exception {
		// the card has the private key, and its root key is unknown, but MTS1 requires alg, the algorithm of the issuer signature, and has two
		VerifyTrustChainMts7ProcessorFactory factory = VerifyTrustChainMts7ProcessorFactory.newBuilder()
				.withParticipantPublicKeys(ParticipantPublicKeys.newBuilder().build())
				.withExecutor(executor)
				.withTrustUnknownRootKeys(true)
				.withRevokedCards(RevokedCards.notChecked())
				.build();

		// an algorithm which is not in MTS1, and no algorithm
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withAlgorithm("ES384")
				.build();
		assertThrows(InvalidCardMts7Exception.class, () -> EmulatedMts7CardVerifiers.process(factory.create(), card).waitForVerify(0));
		EmulatedMts7Card otherCard = EmulatedMts7Card.newBuilder(issuer)
				.withoutAlgorithm()
				.build();
		assertThrows(InvalidCardMts7Exception.class, () -> EmulatedMts7CardVerifiers.process(factory.create(), otherCard).waitForVerify(0));
	}

}
