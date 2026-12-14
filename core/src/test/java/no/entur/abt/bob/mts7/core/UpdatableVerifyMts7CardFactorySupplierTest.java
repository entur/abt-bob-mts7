package no.entur.abt.bob.mts7.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.stream.Collectors;

import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.dataformat.cbor.databind.CBORMapper;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;

import no.entur.abt.bob.api.pm.model.MtbJwkPublic;
import no.entur.abt.bob.api.pm.model.ParticipantMetadata;
import no.entur.abt.bob.mts7.core.exception.TrustChainInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.pki.IccPublicKeyFactory;
import no.entur.abt.bob.mts7.core.pki.IssuerPublicKey;
import no.entur.abt.bob.mts7.core.pki.ParticipantPublicKeys;
import no.entur.abt.bob.mts7.core.pki.ThumbprintFactory;

public class UpdatableVerifyMts7CardFactorySupplierTest {

	@Test
	public void testUnknownRootKeysAreNeverTrusted() {
		UpdatableVerifyMts7CardFactorySupplier supplier = new UpdatableVerifyMts7CardFactorySupplier(null);

		assertFalse(supplier.getVerifyMts7CardFactory().isTrustUnknownRootKeys());
		assertEquals(Collections.emptySet(), supplier.getParticipantPublicKeys().getParticipantIds());

		supplier.update(Arrays.asList(participant(10, "Ten", key("ten:1"))));

		assertFalse(supplier.getVerifyMts7CardFactory().isTrustUnknownRootKeys());
		assertEquals(Collections.singleton(10L), supplier.getParticipantPublicKeys().getParticipantIds());
	}

	@Test
	public void testKeysWhichAreNoLongerInTheSetAreRemoved() throws Exception {
		UpdatableVerifyMts7CardFactorySupplier supplier = new UpdatableVerifyMts7CardFactorySupplier(null);
		supplier.update(Arrays.asList(participant(10, "Ten", key("ten:1"))));
		ECKey elevenKey = key("eleven:1");

		supplier.update(Arrays.asList(participant(11, "Eleven", elevenKey)));

		assertEquals(Collections.singleton(11L), supplier.getParticipantPublicKeys().getParticipantIds());
		assertNull(supplier.getParticipantPublicKeys().getIssuerPublicKey(10, "ten:1"));
		assertTrue(verifies(supplier, 11, elevenKey));
	}

	@Test
	public void testSignatureConstraintOfAKeyIsKept() throws Exception {
		// a key for tickets only (bob_sc), which is not for the certificate of a card
		MtbJwkPublic ticketKey = mtbKey(key("ten:1")).bobSc(MtbJwkPublic.BobScEnum.TICKET);
		MtbJwkPublic cardKey = mtbKey(key("ten:2")).bobSc(MtbJwkPublic.BobScEnum.ID);
		UpdatableVerifyMts7CardFactorySupplier supplier = new UpdatableVerifyMts7CardFactorySupplier(null);

		supplier.update(Arrays.asList(participant(10, "Ten", ticketKey, cardKey)));

		assertTrue(supplier.getParticipantPublicKeys().getIssuerPublicKey(10, "ten:1").isTicketsOnly());
		assertFalse(supplier.getParticipantPublicKeys().getIssuerPublicKey(10, "ten:2").isTicketsOnly());
	}

	@Test
	public void testKeyWhichGetsASignatureConstraintIsUpdated() throws Exception {
		// the same key, which the issuer then says is for tickets only
		ECKey key = key("ten:1");
		UpdatableVerifyMts7CardFactorySupplier supplier = new UpdatableVerifyMts7CardFactorySupplier(null);
		supplier.update(Arrays.asList(participant(10, "Ten", mtbKey(key))));
		assertFalse(supplier.getParticipantPublicKeys().getIssuerPublicKey(10, "ten:1").isTicketsOnly());

		supplier.update(Arrays.asList(participant(10, "Ten", mtbKey(key).bobSc(MtbJwkPublic.BobScEnum.TICKET))));

		assertTrue(supplier.getParticipantPublicKeys().getIssuerPublicKey(10, "ten:1").isTicketsOnly());
	}

	@Test
	public void testNullParticipantIsSkipped() throws Exception {
		// as when the issuer keys are built: the rest of the set is used
		ECKey key = key("ten:1");
		UpdatableVerifyMts7CardFactorySupplier supplier = new UpdatableVerifyMts7CardFactorySupplier(null);

		supplier.update(Arrays.asList((ParticipantMetadata) null, participant(10, "Ten", key)));

		assertEquals(Collections.singleton(10L), supplier.getParticipantPublicKeys().getParticipantIds());
		assertTrue(verifies(supplier, 10, key));
	}

	@Test
	public void testSetWithANullParticipantOnlyIsRefusedAndTheKeysInUseAreKept() {
		// a set without keys, as documented, rather than a set which could not be read
		UpdatableVerifyMts7CardFactorySupplier supplier = new UpdatableVerifyMts7CardFactorySupplier(null);
		supplier.update(Arrays.asList(participant(10, "Ten", key("ten:1"))));
		VerifyMts7CardFactory factory = supplier.getVerifyMts7CardFactory();

		assertThrows(IllegalArgumentException.class, () -> supplier.update(Collections.singletonList((ParticipantMetadata) null)));

		assertSame(factory, supplier.getVerifyMts7CardFactory());
		assertEquals(Collections.singleton(10L), supplier.getParticipantPublicKeys().getParticipantIds());
	}

	@Test
	public void testSetWithoutKeysIsRefusedAndTheKeysInUseAreKept() {
		UpdatableVerifyMts7CardFactorySupplier supplier = new UpdatableVerifyMts7CardFactorySupplier(null);
		supplier.update(Arrays.asList(participant(10, "Ten", key("ten:1"))));
		VerifyMts7CardFactory factory = supplier.getVerifyMts7CardFactory();

		assertThrows(IllegalArgumentException.class, () -> supplier.update(Arrays.asList(new ParticipantMetadata().pid(11L).organisationName("Eleven"))));
		assertThrows(IllegalArgumentException.class, () -> supplier.update(Collections.<ParticipantMetadata>emptyList()));

		assertSame(factory, supplier.getVerifyMts7CardFactory());
		assertEquals(Collections.singleton(10L), supplier.getParticipantPublicKeys().getParticipantIds());
	}

	@Test
	public void testSetOfKeysWhichCannotBeUsedIsRefused() {
		// garbage does not count as keys
		UpdatableVerifyMts7CardFactorySupplier supplier = new UpdatableVerifyMts7CardFactorySupplier(null);
		supplier.update(Arrays.asList(participant(10, "Ten", key("ten:1"))));
		VerifyMts7CardFactory factory = supplier.getVerifyMts7CardFactory();

		IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
				() -> supplier.update(Arrays.asList(participant(11, "Eleven", invalidKey("11:1"), invalidKey("11:2")))));

		assertTrue(e.getMessage().contains("0 issuer keys which can be used"), e.getMessage());
		assertSame(factory, supplier.getVerifyMts7CardFactory());
	}

	@Test
	public void testAFewKeysWhichCannotBeUsedDoNotStopTheUpdate() throws Exception {
		UpdatableVerifyMts7CardFactorySupplier supplier = new UpdatableVerifyMts7CardFactorySupplier(null);
		ECKey elevenKey = key("eleven:1");

		supplier.update(Arrays.asList(participant(11, "Eleven", invalidKey("11:0"), mtbKey(elevenKey))));

		assertEquals(Collections.singleton(11L), supplier.getParticipantPublicKeys().getParticipantIds());
		assertTrue(verifies(supplier, 11, elevenKey));
	}

	@Test
	public void testTooFewValidKeysIsRefused() {
		UpdatableVerifyMts7CardFactorySupplier supplier = UpdatableVerifyMts7CardFactorySupplier.newBuilder()
				.withMinimumValidKeys(2)
				.withMaximumInvalidKeys(0)
				.build();

		IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> supplier.update(Arrays.asList(participant(10, "Ten", key("ten:1")))));
		assertTrue(e.getMessage().contains("at least 2"), e.getMessage());

		supplier.update(Arrays.asList(participant(10, "Ten", key("ten:1"), key("ten:2"))));
		assertEquals(Collections.singleton(10L), supplier.getParticipantPublicKeys().getParticipantIds());
	}

	@Test
	public void testTooManyInvalidKeysIsRefused() {
		UpdatableVerifyMts7CardFactorySupplier supplier = UpdatableVerifyMts7CardFactorySupplier.newBuilder().withMaximumInvalidKeys(1).build();
		supplier.update(Arrays.asList(participant(10, "Ten", key("ten:1"))));
		VerifyMts7CardFactory factory = supplier.getVerifyMts7CardFactory();

		IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
				() -> supplier.update(Arrays.asList(participant(11, "Eleven", invalidKey("11:0"), invalidKey("11:1"), mtbKey(key("eleven:1"))))));
		assertTrue(e.getMessage().contains("at most 1"), e.getMessage());
		assertSame(factory, supplier.getVerifyMts7CardFactory());

		// the maximum is accepted
		supplier.update(Arrays.asList(participant(11, "Eleven", invalidKey("11:0"), mtbKey(key("eleven:1")))));
		assertEquals(Collections.singleton(11L), supplier.getParticipantPublicKeys().getParticipantIds());
	}

	@Test
	public void testKeysAreCreatedWhenTheSetIsLoaded() {
		UpdatableVerifyMts7CardFactorySupplier supplier = new UpdatableVerifyMts7CardFactorySupplier(null);
		supplier.update(Arrays.asList(participant(11, "Eleven", invalidKey("11:0"), mtbKey(key("eleven:1")))));

		// already created: the key which cannot be used is known
		ParticipantPublicKeys.Issuer issuer = supplier.getParticipantPublicKeys().getIssuer(11);
		assertEquals(1, issuer.createKeys().size());
		assertEquals(1, supplier.getParticipantPublicKeys().createKeys());
	}

	@Test
	public void testUnchangedSetKeepsFactory() {
		UpdatableVerifyMts7CardFactorySupplier supplier = new UpdatableVerifyMts7CardFactorySupplier(null);
		ECKey tenKey = key("ten:1");
		supplier.update(Arrays.asList(participant(10, "Ten", tenKey)));
		VerifyMts7CardFactory factory = supplier.getVerifyMts7CardFactory();

		// equal, but not the same instances, as when the set is parsed again
		supplier.update(Arrays.asList(participant(10, "Ten", tenKey)));
		assertSame(factory, supplier.getVerifyMts7CardFactory());

		supplier.update(Arrays.asList(participant(10, "Ten", tenKey), participant(11, "Eleven", key("eleven:1"))));
		assertNotSame(factory, supplier.getVerifyMts7CardFactory());
		assertEquals(new HashSet<>(Arrays.asList(10L, 11L)), supplier.getParticipantPublicKeys().getParticipantIds());
	}

	@Test
	public void testTooFewParticipantsIsRefused() {
		UpdatableVerifyMts7CardFactorySupplier supplier = UpdatableVerifyMts7CardFactorySupplier.newBuilder().withMinimumParticipants(2).build();

		// a participant whose keys cannot be used does not count
		IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
				() -> supplier.update(Arrays.asList(participant(10, "Ten", key("ten:1")), participant(11, "Eleven", invalidKey("11:1")))));
		assertTrue(e.getMessage().contains("1 participants with issuer keys which can be used, at least 2"), e.getMessage());

		supplier.update(Arrays.asList(participant(10, "Ten", key("ten:1")), participant(11, "Eleven", key("eleven:1"))));
		assertEquals(new HashSet<>(Arrays.asList(10L, 11L)), supplier.getParticipantPublicKeys().getParticipantIds());
	}

	@Test
	public void testRequiredParticipantsMustHaveKeysWhichCanBeUsed() {
		UpdatableVerifyMts7CardFactorySupplier supplier = UpdatableVerifyMts7CardFactorySupplier.newBuilder()
				.withRequiredParticipant(10)
				.withRequiredParticipants(Arrays.asList(11L))
				.build();
		supplier.update(Arrays.asList(participant(10, "Ten", key("ten:1")), participant(11, "Eleven", key("eleven:1"))));
		VerifyMts7CardFactory factory = supplier.getVerifyMts7CardFactory();

		// missing
		IllegalArgumentException missing = assertThrows(IllegalArgumentException.class,
				() -> supplier.update(Arrays.asList(participant(10, "Ten", key("ten:1")), participant(12, "Twelve", key("twelve:1")))));
		assertTrue(missing.getMessage().contains("required participants [11]"), missing.getMessage());

		// without keys which can be used
		IllegalArgumentException invalid = assertThrows(IllegalArgumentException.class,
				() -> supplier.update(Arrays.asList(participant(10, "Ten", invalidKey("10:1")), participant(11, "Eleven", key("eleven:1")))));
		assertTrue(invalid.getMessage().contains("required participants [10]"), invalid.getMessage());

		assertSame(factory, supplier.getVerifyMts7CardFactory());
	}

	@Test
	public void testLimits() {
		UpdatableVerifyMts7CardFactorySupplier supplier = new UpdatableVerifyMts7CardFactorySupplier(null);
		assertEquals(UpdatableVerifyMts7CardFactorySupplier.DEFAULT_MINIMUM_VALID_KEYS, supplier.getMinimumValidKeys());
		assertEquals(UpdatableVerifyMts7CardFactorySupplier.DEFAULT_MAXIMUM_INVALID_KEYS, supplier.getMaximumInvalidKeys());
		assertEquals(UpdatableVerifyMts7CardFactorySupplier.DEFAULT_MINIMUM_PARTICIPANTS, supplier.getMinimumParticipants());
		assertEquals(Collections.emptySet(), supplier.getRequiredParticipants());

		// a minimum of zero valid keys would accept garbage
		assertThrows(IllegalArgumentException.class, () -> UpdatableVerifyMts7CardFactorySupplier.newBuilder().withMinimumValidKeys(0).build());
		assertThrows(IllegalArgumentException.class, () -> UpdatableVerifyMts7CardFactorySupplier.newBuilder().withMaximumInvalidKeys(-1).build());
		assertThrows(IllegalArgumentException.class, () -> UpdatableVerifyMts7CardFactorySupplier.newBuilder().withMinimumParticipants(0).build());
		assertNotNull(UpdatableVerifyMts7CardFactorySupplier.newBuilder().withMaximumInvalidKeys(0).build());
	}

	@Test
	public void testUnknownIssuerKeyPolicy() throws Exception {
		UnknownIssuerKeyPolicy policy = UnknownIssuerKeyPolicy.blameKeys();
		UpdatableVerifyMts7CardFactorySupplier supplier = UpdatableVerifyMts7CardFactorySupplier.newBuilder().withUnknownIssuerKeyPolicy(policy).build();

		assertSame(policy, supplier.getUnknownIssuerKeyPolicy());

		ECKey elevenKey = new ECKeyGenerator(Curve.P_256).keyID("11:1").generate();
		supplier.update(Arrays.asList(participant(11, "Eleven", elevenKey)));
		assertSame(policy, supplier.getVerifyMts7CardFactory().getUnknownIssuerKeyPolicy());

		// by default the card, but not when there are no keys at all, as before a set has been loaded
		UpdatableVerifyMts7CardFactorySupplier defaults = UpdatableVerifyMts7CardFactorySupplier.newBuilder().build();
		assertTrue(defaults.getUnknownIssuerKeyPolicy()
				.isCardToBlame(10, "10:1", ParticipantPublicKeys.newBuilder()
						.withParticipant(participant(11, "Eleven", elevenKey))
						.build(), Instant.now()));
		assertFalse(defaults.getUnknownIssuerKeyPolicy().isCardToBlame(10, "10:1", ParticipantPublicKeys.newBuilder().build(), Instant.now()));
		assertFalse(defaults.getVerifyMts7CardFactory()
				.getUnknownIssuerKeyPolicy()
				.isCardToBlame(10, "10:1", ParticipantPublicKeys.newBuilder().build(), Instant.now()));

		defaults.update(Arrays.asList(participant(11, "Eleven", elevenKey)));
		assertSame(defaults.getUnknownIssuerKeyPolicy(), defaults.getVerifyMts7CardFactory().getUnknownIssuerKeyPolicy());
	}

	@Test
	public void testIssuerKeysSayWhenTheSetWasLoadedFromItsSource() throws Exception {
		Instant loaded = Instant.parse("2026-11-27T12:00:00Z");
		ECKey elevenKey = new ECKeyGenerator(Curve.P_256).keyID("11:1").generate();
		ECKey twelveKey = new ECKeyGenerator(Curve.P_256).keyID("12:1").generate();
		UpdatableVerifyMts7CardFactorySupplier supplier = UpdatableVerifyMts7CardFactorySupplier.newBuilder().build();

		// nothing to confirm before a set has been loaded
		supplier.confirmUpToDate(loaded);
		assertNull(supplier.getParticipantPublicKeys().getConfirmedUpToDateAt());

		// without a time, the keys do not say how fresh they are
		supplier.update(Arrays.asList(participant(11, "Eleven", elevenKey)));
		assertNull(supplier.getParticipantPublicKeys().getLoadedFromSourceAt());
		assertNull(supplier.getParticipantPublicKeys().getConfirmedUpToDateAt());

		supplier.update(Arrays.asList(participant(11, "Eleven", elevenKey), participant(12, "Twelve", twelveKey)), loaded);
		ParticipantPublicKeys keys = supplier.getParticipantPublicKeys();
		assertEquals(loaded, keys.getLoadedFromSourceAt());
		assertNull(keys.getCheckedUpToDateAt());
		assertEquals(loaded, keys.getConfirmedUpToDateAt());

		// the same set again: the keys in use are kept, and are still up to date
		supplier.update(Arrays.asList(participant(11, "Eleven", elevenKey), participant(12, "Twelve", twelveKey)), loaded.plusSeconds(60));
		assertSame(keys, supplier.getParticipantPublicKeys());
		assertEquals(loaded, keys.getLoadedFromSourceAt());
		assertEquals(loaded.plusSeconds(60), keys.getCheckedUpToDateAt());

		// the same set again without a time does not confirm anything
		supplier.update(Arrays.asList(participant(11, "Eleven", elevenKey), participant(12, "Twelve", twelveKey)));
		assertEquals(loaded.plusSeconds(60), keys.getConfirmedUpToDateAt());

		// the source says that nothing has changed
		supplier.confirmUpToDate(loaded.plusSeconds(120));
		assertSame(keys, supplier.getParticipantPublicKeys());
		assertEquals(loaded.plusSeconds(120), keys.getConfirmedUpToDateAt());

		// a set which is refused does not confirm the keys in use
		assertThrows(IllegalArgumentException.class, () -> supplier.update(Arrays.asList(participant(11, "Eleven", new ECKey[0])), loaded.plusSeconds(180)));
		assertSame(keys, supplier.getParticipantPublicKeys());
		assertEquals(loaded.plusSeconds(120), keys.getConfirmedUpToDateAt());
	}

	@Test
	public void testPolicyGoesByWhenTheIssuerKeysWereConfirmed() throws Exception {
		Instant now = Instant.parse("2026-11-27T12:00:00Z");
		Duration day = Duration.ofDays(1);
		UnknownIssuerKeyPolicy policy = UnknownIssuerKeyPolicy.blameCardIfConfirmedWithin(day);
		UpdatableVerifyMts7CardFactorySupplier supplier = UpdatableVerifyMts7CardFactorySupplier.newBuilder().withUnknownIssuerKeyPolicy(policy).build();
		ECKey elevenKey = new ECKeyGenerator(Curve.P_256).keyID("11:1").generate();

		// a set from a copy which was loaded from the source two days ago: a key which is not in it may be new
		supplier.update(Arrays.asList(participant(11, "Eleven", elevenKey)), now.minus(day).minus(day));
		assertFalse(isCardToBlame(supplier, now));

		// the source says that the set is still up to date
		supplier.confirmUpToDate(now);
		assertTrue(isCardToBlame(supplier, now));
	}

	@Test
	public void testHelpersAreReusedAcrossUpdates() throws Exception {
		UpdatableVerifyMts7CardFactorySupplier supplier = new UpdatableVerifyMts7CardFactorySupplier(null);
		VerifyMts7CardFactory initial = supplier.getVerifyMts7CardFactory();

		supplier.update(Arrays.asList(participant(10, "Ten", key("ten:1"))));
		VerifyMts7CardFactory updated = supplier.getVerifyMts7CardFactory();
		assertNotSame(initial, updated);
		assertSame(initial.getCborMapper(), updated.getCborMapper());
		assertSame(initial.getIccPublicKeyFactory(), updated.getIccPublicKeyFactory());
		assertSame(initial.getEnricher(), updated.getEnricher());
		assertSame(initial.getThumbprintFactory(), updated.getThumbprintFactory());

		IccPublicKeyFactory iccPublicKeyFactory = new IccPublicKeyFactory(null);
		Mts7CardEnricher enricher = new Mts7CardEnricher();
		CBORMapper cborMapper = new CBORMapper();
		ThumbprintFactory thumbprintFactory = new ThumbprintFactory(null);
		UpdatableVerifyMts7CardFactorySupplier shared = UpdatableVerifyMts7CardFactorySupplier.newBuilder()
				.withIccPublicKeyFactory(iccPublicKeyFactory)
				.withEnricher(enricher)
				.withCborMapper(cborMapper)
				.withThumbprintFactory(thumbprintFactory)
				.build();
		shared.update(Arrays.asList(participant(11, "Eleven", key("eleven:1"))));
		VerifyMts7CardFactory sharedFactory = shared.getVerifyMts7CardFactory();
		assertSame(iccPublicKeyFactory, sharedFactory.getIccPublicKeyFactory());
		assertSame(enricher, sharedFactory.getEnricher());
		assertSame(cborMapper, sharedFactory.getCborMapper());
		assertSame(thumbprintFactory, sharedFactory.getThumbprintFactory());
	}

	private static boolean isCardToBlame(UpdatableVerifyMts7CardFactorySupplier supplier, Instant now) {
		VerifyMts7CardFactory factory = supplier.getVerifyMts7CardFactory();
		return factory.getUnknownIssuerKeyPolicy().isCardToBlame(10, "10:1", supplier.getParticipantPublicKeys(), now);
	}

	/**
	 * @return whether the issuer key of the supplier with the id of the given key verifies a signature made with the given key
	 */

	private static boolean verifies(UpdatableVerifyMts7CardFactorySupplier supplier, long pid, ECKey signer) throws Exception {
		byte[] data = "issuer signed data".getBytes(StandardCharsets.UTF_8);
		byte[] signature = new ECDSASigner(signer).sign(new JWSHeader(JWSAlgorithm.ES256), data).decode();
		IssuerPublicKey issuerPublicKey = supplier.getParticipantPublicKeys().getIssuerPublicKey(pid, signer.getKeyID());
		try {
			issuerPublicKey.verify(data, signature);
			return true;
		} catch (TrustChainInvalidCardMts7Exception e) {
			return false;
		}
	}

	private static ParticipantMetadata participant(long pid, String name, ECKey... keys) {
		return participant(pid, name, Arrays.stream(keys).map(UpdatableVerifyMts7CardFactorySupplierTest::mtbKey).toArray(MtbJwkPublic[]::new));
	}

	private static ParticipantMetadata participant(long pid, String name, MtbJwkPublic... keys) {
		List<MtbJwkPublic> list = Arrays.stream(keys).collect(Collectors.toList());
		return new ParticipantMetadata().pid(pid).organisationName(name).mtbPublicKeys(list);
	}

	private static MtbJwkPublic mtbKey(ECKey key) {
		return new MtbJwkPublic().kty("EC").kid(key.getKeyID()).crv("P-256").x(key.getX().toString()).y(key.getY().toString());
	}

	// not a point on the curve
	private static MtbJwkPublic invalidKey(String kid) {
		return new MtbJwkPublic().kty("EC").kid(kid).crv("P-256").x("AAAA").y("AAAA");
	}

	private static ECKey key(String kid) {
		try {
			return new ECKeyGenerator(Curve.P_256).keyID(kid).generate();
		} catch (JOSEException e) {
			throw new IllegalStateException(e);
		}
	}

}
