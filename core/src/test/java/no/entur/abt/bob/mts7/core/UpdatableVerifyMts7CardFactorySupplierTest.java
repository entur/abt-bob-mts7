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
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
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
import no.entur.abt.bob.mts7.core.exception.OutdatedIssuerKeysException;
import no.entur.abt.bob.mts7.core.exception.TrustChainInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.pki.IccPublicKeyFactory;
import no.entur.abt.bob.mts7.core.pki.IssuerPublicKey;
import no.entur.abt.bob.mts7.core.pki.ParticipantPublicKeys;
import no.entur.abt.bob.mts7.core.pki.ThumbprintFactory;
import no.entur.abt.bob.mts7.core.pki.jws.VerifiedParticipantMetadata;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7Card;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7CardIssuer;

public class UpdatableVerifyMts7CardFactorySupplierTest {

	@Test
	public void testUnknownRootKeysAreNeverTrusted() {
		UpdatableVerifyMts7CardFactorySupplier supplier = new UpdatableVerifyMts7CardFactorySupplier(null, RevokedCards.notChecked());

		assertFalse(supplier.getVerifyMts7CardFactory().isTrustUnknownRootKeys());
		assertEquals(Collections.emptySet(), supplier.getParticipantPublicKeys().getParticipantIds());

		update(supplier, Arrays.asList(participant(10, "Ten", key("ten:1"))));

		assertFalse(supplier.getVerifyMts7CardFactory().isTrustUnknownRootKeys());
		assertEquals(Collections.singleton(10L), supplier.getParticipantPublicKeys().getParticipantIds());
	}

	@Test
	public void testKeysWhichAreNoLongerInTheSetAreRemoved() throws Exception {
		UpdatableVerifyMts7CardFactorySupplier supplier = new UpdatableVerifyMts7CardFactorySupplier(null, RevokedCards.notChecked());
		update(supplier, Arrays.asList(participant(10, "Ten", key("ten:1"))));
		ECKey elevenKey = key("eleven:1");

		update(supplier, Arrays.asList(participant(11, "Eleven", elevenKey)));

		assertEquals(Collections.singleton(11L), supplier.getParticipantPublicKeys().getParticipantIds());
		assertNull(supplier.getParticipantPublicKeys().getIssuerPublicKey(10, "ten:1"));
		assertTrue(verifies(supplier, 11, elevenKey));
	}

	@Test
	public void testSignatureConstraintOfAKeyIsKept() throws Exception {
		// a key for tickets only (bob_sc), which is not for the certificate of a card
		MtbJwkPublic ticketKey = mtbKey(key("ten:1")).bobSc(MtbJwkPublic.BobScEnum.TICKET);
		MtbJwkPublic cardKey = mtbKey(key("ten:2")).bobSc(MtbJwkPublic.BobScEnum.ID);
		UpdatableVerifyMts7CardFactorySupplier supplier = new UpdatableVerifyMts7CardFactorySupplier(null, RevokedCards.notChecked());

		update(supplier, Arrays.asList(participant(10, "Ten", ticketKey, cardKey)));

		assertTrue(supplier.getParticipantPublicKeys().getIssuerPublicKey(10, "ten:1").isTicketsOnly());
		assertFalse(supplier.getParticipantPublicKeys().getIssuerPublicKey(10, "ten:2").isTicketsOnly());
	}

	@Test
	public void testKeyWhichGetsASignatureConstraintIsUpdated() throws Exception {
		// the same key, which the issuer then says is for tickets only
		ECKey key = key("ten:1");
		UpdatableVerifyMts7CardFactorySupplier supplier = new UpdatableVerifyMts7CardFactorySupplier(null, RevokedCards.notChecked());
		update(supplier, Arrays.asList(participant(10, "Ten", mtbKey(key))));
		assertFalse(supplier.getParticipantPublicKeys().getIssuerPublicKey(10, "ten:1").isTicketsOnly());

		update(supplier, Arrays.asList(participant(10, "Ten", mtbKey(key).bobSc(MtbJwkPublic.BobScEnum.TICKET))));

		assertTrue(supplier.getParticipantPublicKeys().getIssuerPublicKey(10, "ten:1").isTicketsOnly());
	}

	@Test
	public void testNullParticipantIsSkipped() throws Exception {
		// as when the issuer keys are built: the rest of the set is used
		ECKey key = key("ten:1");
		UpdatableVerifyMts7CardFactorySupplier supplier = new UpdatableVerifyMts7CardFactorySupplier(null, RevokedCards.notChecked());

		update(supplier, Arrays.asList((ParticipantMetadata) null, participant(10, "Ten", key)));

		assertEquals(Collections.singleton(10L), supplier.getParticipantPublicKeys().getParticipantIds());
		assertTrue(verifies(supplier, 10, key));
	}

	@Test
	public void testSetWithANullParticipantOnlyIsRefusedAndTheKeysInUseAreKept() {
		// a set without keys, as documented, rather than a set which could not be read
		UpdatableVerifyMts7CardFactorySupplier supplier = new UpdatableVerifyMts7CardFactorySupplier(null, RevokedCards.notChecked());
		update(supplier, Arrays.asList(participant(10, "Ten", key("ten:1"))));
		VerifyMts7CardFactory factory = supplier.getVerifyMts7CardFactory();

		assertThrows(IllegalArgumentException.class, () -> update(supplier, Collections.singletonList((ParticipantMetadata) null)));

		assertSame(factory, supplier.getVerifyMts7CardFactory());
		assertEquals(Collections.singleton(10L), supplier.getParticipantPublicKeys().getParticipantIds());
	}

	@Test
	public void testSetWithoutKeysIsRefusedAndTheKeysInUseAreKept() {
		UpdatableVerifyMts7CardFactorySupplier supplier = new UpdatableVerifyMts7CardFactorySupplier(null, RevokedCards.notChecked());
		update(supplier, Arrays.asList(participant(10, "Ten", key("ten:1"))));
		VerifyMts7CardFactory factory = supplier.getVerifyMts7CardFactory();

		assertThrows(IllegalArgumentException.class, () -> update(supplier, Arrays.asList(new ParticipantMetadata().pid(11L).organisationName("Eleven"))));
		assertThrows(IllegalArgumentException.class, () -> update(supplier, Collections.<ParticipantMetadata>emptyList()));

		assertSame(factory, supplier.getVerifyMts7CardFactory());
		assertEquals(Collections.singleton(10L), supplier.getParticipantPublicKeys().getParticipantIds());
	}

	@Test
	public void testSetOfKeysWhichCannotBeUsedIsRefused() {
		// garbage does not count as keys
		UpdatableVerifyMts7CardFactorySupplier supplier = new UpdatableVerifyMts7CardFactorySupplier(null, RevokedCards.notChecked());
		update(supplier, Arrays.asList(participant(10, "Ten", key("ten:1"))));
		VerifyMts7CardFactory factory = supplier.getVerifyMts7CardFactory();

		IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
				() -> update(supplier, Arrays.asList(participant(11, "Eleven", invalidKey("11:1"), invalidKey("11:2")))));

		assertTrue(e.getMessage().contains("0 issuer keys which can be used"), e.getMessage());
		assertSame(factory, supplier.getVerifyMts7CardFactory());
	}

	@Test
	public void testAFewKeysWhichCannotBeUsedDoNotStopTheUpdate() throws Exception {
		UpdatableVerifyMts7CardFactorySupplier supplier = new UpdatableVerifyMts7CardFactorySupplier(null, RevokedCards.notChecked());
		ECKey elevenKey = key("eleven:1");

		update(supplier, Arrays.asList(participant(11, "Eleven", invalidKey("11:0"), mtbKey(elevenKey))));

		assertEquals(Collections.singleton(11L), supplier.getParticipantPublicKeys().getParticipantIds());
		assertTrue(verifies(supplier, 11, elevenKey));
	}

	@Test
	public void testTooFewValidKeysIsRefused() {
		UpdatableVerifyMts7CardFactorySupplier supplier = UpdatableVerifyMts7CardFactorySupplier.newBuilder()
				.withMinimumValidKeys(2)
				.withMaximumInvalidKeys(0)
				.withRevokedCards(RevokedCards.notChecked())
				.build();

		IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> update(supplier, Arrays.asList(participant(10, "Ten", key("ten:1")))));
		assertTrue(e.getMessage().contains("at least 2"), e.getMessage());

		update(supplier, Arrays.asList(participant(10, "Ten", key("ten:1"), key("ten:2"))));
		assertEquals(Collections.singleton(10L), supplier.getParticipantPublicKeys().getParticipantIds());
	}

	@Test
	public void testTooManyInvalidKeysIsRefused() {
		UpdatableVerifyMts7CardFactorySupplier supplier = UpdatableVerifyMts7CardFactorySupplier.newBuilder()
				.withMaximumInvalidKeys(1)
				.withRevokedCards(RevokedCards.notChecked())
				.build();
		update(supplier, Arrays.asList(participant(10, "Ten", key("ten:1"))));
		VerifyMts7CardFactory factory = supplier.getVerifyMts7CardFactory();

		IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
				() -> update(supplier, Arrays.asList(participant(11, "Eleven", invalidKey("11:0"), invalidKey("11:1"), mtbKey(key("eleven:1"))))));
		assertTrue(e.getMessage().contains("at most 1"), e.getMessage());
		assertSame(factory, supplier.getVerifyMts7CardFactory());

		// the maximum is accepted
		update(supplier, Arrays.asList(participant(11, "Eleven", invalidKey("11:0"), mtbKey(key("eleven:1")))));
		assertEquals(Collections.singleton(11L), supplier.getParticipantPublicKeys().getParticipantIds());
	}

	@Test
	public void testKeysAreCreatedWhenTheSetIsLoaded() {
		UpdatableVerifyMts7CardFactorySupplier supplier = new UpdatableVerifyMts7CardFactorySupplier(null, RevokedCards.notChecked());
		update(supplier, Arrays.asList(participant(11, "Eleven", invalidKey("11:0"), mtbKey(key("eleven:1")))));

		// already created: the key which cannot be used is known
		ParticipantPublicKeys.Issuer issuer = supplier.getParticipantPublicKeys().getIssuer(11);
		assertEquals(1, issuer.createKeys().size());
		assertEquals(1, supplier.getParticipantPublicKeys().createKeys());
	}

	@Test
	public void testUnchangedSetKeepsFactory() {
		UpdatableVerifyMts7CardFactorySupplier supplier = new UpdatableVerifyMts7CardFactorySupplier(null, RevokedCards.notChecked());
		ECKey tenKey = key("ten:1");
		update(supplier, Arrays.asList(participant(10, "Ten", tenKey)));
		VerifyMts7CardFactory factory = supplier.getVerifyMts7CardFactory();

		// equal, but not the same instances, as when the set is parsed again
		update(supplier, Arrays.asList(participant(10, "Ten", tenKey)));
		assertSame(factory, supplier.getVerifyMts7CardFactory());

		update(supplier, Arrays.asList(participant(10, "Ten", tenKey), participant(11, "Eleven", key("eleven:1"))));
		assertNotSame(factory, supplier.getVerifyMts7CardFactory());
		assertEquals(new HashSet<>(Arrays.asList(10L, 11L)), supplier.getParticipantPublicKeys().getParticipantIds());
	}

	@Test
	public void testTooFewParticipantsIsRefused() {
		UpdatableVerifyMts7CardFactorySupplier supplier = UpdatableVerifyMts7CardFactorySupplier.newBuilder()
				.withMinimumParticipants(2)
				.withRevokedCards(RevokedCards.notChecked())
				.build();

		// a participant whose keys cannot be used does not count
		IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
				() -> update(supplier, Arrays.asList(participant(10, "Ten", key("ten:1")), participant(11, "Eleven", invalidKey("11:1")))));
		assertTrue(e.getMessage().contains("1 participants with issuer keys which can be used, at least 2"), e.getMessage());

		update(supplier, Arrays.asList(participant(10, "Ten", key("ten:1")), participant(11, "Eleven", key("eleven:1"))));
		assertEquals(new HashSet<>(Arrays.asList(10L, 11L)), supplier.getParticipantPublicKeys().getParticipantIds());
	}

	@Test
	public void testRequiredParticipantsMustHaveKeysWhichCanBeUsed() {
		UpdatableVerifyMts7CardFactorySupplier supplier = UpdatableVerifyMts7CardFactorySupplier.newBuilder()
				.withRequiredParticipant(10)
				.withRequiredParticipants(Arrays.asList(11L))
				.withRevokedCards(RevokedCards.notChecked())
				.build();
		update(supplier, Arrays.asList(participant(10, "Ten", key("ten:1")), participant(11, "Eleven", key("eleven:1"))));
		VerifyMts7CardFactory factory = supplier.getVerifyMts7CardFactory();

		// missing
		IllegalArgumentException missing = assertThrows(IllegalArgumentException.class,
				() -> update(supplier, Arrays.asList(participant(10, "Ten", key("ten:1")), participant(12, "Twelve", key("twelve:1")))));
		assertTrue(missing.getMessage().contains("required participants [11]"), missing.getMessage());

		// without keys which can be used
		IllegalArgumentException invalid = assertThrows(IllegalArgumentException.class,
				() -> update(supplier, Arrays.asList(participant(10, "Ten", invalidKey("10:1")), participant(11, "Eleven", key("eleven:1")))));
		assertTrue(invalid.getMessage().contains("required participants [10]"), invalid.getMessage());

		assertSame(factory, supplier.getVerifyMts7CardFactory());
	}

	@Test
	public void testSetWithALowerSerialIsRefused() throws Exception {
		UpdatableVerifyMts7CardFactorySupplier supplier = UpdatableVerifyMts7CardFactorySupplier.newBuilder()
				.withRevokedCards(RevokedCards.notChecked())
				.build();
		List<ParticipantMetadata> before = Arrays.asList(participant(10, "Ten", key("ten:1"), key("ten:2")));
		List<ParticipantMetadata> withdrawn = Arrays.asList(participant(10, "Ten", key("ten:2")));
		Instant now = Instant.now();
		supplier.update(signed(before, 1L, null), now);
		supplier.update(signed(withdrawn, 2L, null), now);

		// also if it was loaded later, from a source which is behind
		assertThrows(IllegalArgumentException.class, () -> supplier.update(signed(before, 1L, null), now.plusSeconds(60)));
		assertNull(supplier.getParticipantPublicKeys().getIssuerPublicKey(10, "ten:1"));

		// the same keys with a higher serial
		supplier.update(signed(withdrawn, 4L, null), now);
		assertThrows(IllegalArgumentException.class, () -> supplier.update(signed(before, 3L, null), now));

		// the publisher decides, not when the set was loaded
		supplier.update(signed(before, 5L, null), now.minusSeconds(60));
		assertNotNull(supplier.getParticipantPublicKeys().getIssuerPublicKey(10, "ten:1"));
	}

	@Test
	public void testSetWithoutASerialDoesNotReplaceOneWithASerial() {
		UpdatableVerifyMts7CardFactorySupplier supplier = UpdatableVerifyMts7CardFactorySupplier.newBuilder()
				.withRevokedCards(RevokedCards.notChecked())
				.build();
		List<ParticipantMetadata> participants = Arrays.asList(participant(10, "Ten", key("ten:1")));
		update(supplier, participants);
		supplier.update(signed(participants, 1L, null), null);

		assertThrows(IllegalArgumentException.class, () -> update(supplier, Arrays.asList(participant(10, "Ten", key("ten:2")))));
		// nor is the serial forgotten
		assertThrows(IllegalArgumentException.class, () -> update(supplier, participants));
		assertThrows(IllegalArgumentException.class, () -> supplier.update(signed(participants, 0L, null), null));
	}

	@Test
	public void testWhenASetWasLoadedDoesNotDecideWhetherItIsUsed() throws Exception {
		UpdatableVerifyMts7CardFactorySupplier supplier = UpdatableVerifyMts7CardFactorySupplier.newBuilder()
				.withRevokedCards(RevokedCards.notChecked())
				.build();
		Instant now = Instant.now();
		List<ParticipantMetadata> participants = Arrays.asList(participant(10, "Ten", key("ten:1")));
		update(supplier, participants, now);

		// as when two downloads finish in another order
		update(supplier, participants, now.minusSeconds(1));
		update(supplier, Arrays.asList(participant(10, "Ten", key("ten:2"))), now.minusSeconds(1));

		assertNotNull(supplier.getParticipantPublicKeys().getIssuerPublicKey(10, "ten:2"));
	}

	@Test
	public void testStopWhenExpired() throws Exception {
		EmulatedMts7CardIssuer issuer = EmulatedMts7CardIssuer.ec(10, "10:1");
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		List<ParticipantMetadata> participants = Arrays.asList(issuer.toParticipantMetadata());
		UpdatableVerifyMts7CardFactorySupplier supplier = UpdatableVerifyMts7CardFactorySupplier.newBuilder()
				.withStopWhenExpired(true)
				.withRevokedCards(RevokedCards.notChecked())
				.build();
		Instant now = Instant.now();

		supplier.update(signed(participants, 1L, now.plus(Duration.ofDays(1))), now);
		assertTrue(supplier.getVerifyMts7CardFactory().create(card.read()).isVerifiedTrustChain());

		supplier.update(signed(participants, 2L, now.minusSeconds(1)), now);
		assertThrows(OutdatedIssuerKeysException.class, () -> supplier.getVerifyMts7CardFactory().create(card.read()));
		// only the publisher can make it valid for longer
		supplier.confirmUpToDate(now);
		assertThrows(OutdatedIssuerKeysException.class, () -> supplier.getVerifyMts7CardFactory().create(card.read()));

		// the same keys, signed again
		supplier.update(signed(participants, 3L, now.plus(Duration.ofDays(1))), now);
		assertTrue(supplier.getVerifyMts7CardFactory().create(card.read()).isVerifiedTrustChain());

		// a new set
		List<ParticipantMetadata> more = Arrays.asList(issuer.toParticipantMetadata(), participant(11, "Eleven", key("11:1")));
		supplier.update(signed(more, 4L, now.minusSeconds(1)), now);
		assertThrows(OutdatedIssuerKeysException.class, () -> supplier.getVerifyMts7CardFactory().create(card.read()));
	}

	@Test
	public void testIssuerKeysAreStillUsedWhenTheSetIsNoLongerValid() throws Exception {
		EmulatedMts7CardIssuer issuer = EmulatedMts7CardIssuer.ec(10, "10:1");
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		List<ParticipantMetadata> participants = Arrays.asList(issuer.toParticipantMetadata());
		UpdatableVerifyMts7CardFactorySupplier supplier = UpdatableVerifyMts7CardFactorySupplier.newBuilder()
				.withRevokedCards(RevokedCards.notChecked())
				.build();

		supplier.update(signed(participants, 2L, Instant.now().minus(Duration.ofDays(30))), null);

		assertFalse(supplier.isStopWhenExpired());
		assertTrue(supplier.getVerifyMts7CardFactory().create(card.read()).isVerifiedTrustChain());
		// an older set is still refused
		assertThrows(IllegalArgumentException.class, () -> supplier.update(signed(participants, 1L, null), null));
	}

	private static void update(UpdatableVerifyMts7CardFactorySupplier supplier, List<ParticipantMetadata> participants) {
		update(supplier, participants, null);
	}

	private static void update(UpdatableVerifyMts7CardFactorySupplier supplier, List<ParticipantMetadata> participants, Instant loadedFromSourceAt) {
		supplier.update(signed(participants, null, null), loadedFromSourceAt);
	}

	private static VerifiedParticipantMetadata signed(List<ParticipantMetadata> participants, Long serial, Instant notValidAfter) {
		JWSHeader.Builder header = new JWSHeader.Builder(JWSAlgorithm.ES256);
		if (serial != null) {
			header.customParam("serial", serial);
		}
		if (notValidAfter != null) {
			header.customParam("notvalidafter", DateTimeFormatter.ofPattern("yyyyMMdd'T'HHmmss'Z'").withZone(ZoneOffset.UTC).format(notValidAfter));
		}
		return new VerifiedParticipantMetadata(participants, null, Collections.singletonList(header.build()));
	}

	@Test
	public void testLimits() {
		UpdatableVerifyMts7CardFactorySupplier supplier = new UpdatableVerifyMts7CardFactorySupplier(null, RevokedCards.notChecked());
		assertEquals(UpdatableVerifyMts7CardFactorySupplier.DEFAULT_MINIMUM_VALID_KEYS, supplier.getMinimumValidKeys());
		assertEquals(UpdatableVerifyMts7CardFactorySupplier.DEFAULT_MAXIMUM_INVALID_KEYS, supplier.getMaximumInvalidKeys());
		assertEquals(UpdatableVerifyMts7CardFactorySupplier.DEFAULT_MINIMUM_PARTICIPANTS, supplier.getMinimumParticipants());
		assertEquals(Collections.emptySet(), supplier.getRequiredParticipants());

		// a minimum of zero valid keys would accept garbage
		assertThrows(IllegalArgumentException.class, () -> UpdatableVerifyMts7CardFactorySupplier.newBuilder()
				.withMinimumValidKeys(0)
				.withRevokedCards(RevokedCards.notChecked())
				.build());
		assertThrows(IllegalArgumentException.class, () -> UpdatableVerifyMts7CardFactorySupplier.newBuilder()
				.withMaximumInvalidKeys(-1)
				.withRevokedCards(RevokedCards.notChecked())
				.build());
		assertThrows(IllegalArgumentException.class, () -> UpdatableVerifyMts7CardFactorySupplier.newBuilder()
				.withMinimumParticipants(0)
				.withRevokedCards(RevokedCards.notChecked())
				.build());
		assertNotNull(UpdatableVerifyMts7CardFactorySupplier.newBuilder().withMaximumInvalidKeys(0).withRevokedCards(RevokedCards.notChecked()).build());
	}

	@Test
	public void testRevokedCardsMustBeGiven() {
		assertThrows(IllegalStateException.class, () -> UpdatableVerifyMts7CardFactorySupplier.newBuilder().build());
		assertThrows(NullPointerException.class, () -> new UpdatableVerifyMts7CardFactorySupplier(null, null));
	}

	@Test
	public void testUnknownIssuerKeyPolicy() throws Exception {
		UnknownIssuerKeyPolicy policy = UnknownIssuerKeyPolicy.blameKeys();
		UpdatableVerifyMts7CardFactorySupplier supplier = UpdatableVerifyMts7CardFactorySupplier.newBuilder()
				.withUnknownIssuerKeyPolicy(policy)
				.withRevokedCards(RevokedCards.notChecked())
				.build();

		assertSame(policy, supplier.getUnknownIssuerKeyPolicy());

		ECKey elevenKey = new ECKeyGenerator(Curve.P_256).keyID("11:1").generate();
		update(supplier, Arrays.asList(participant(11, "Eleven", elevenKey)));
		assertSame(policy, supplier.getVerifyMts7CardFactory().getUnknownIssuerKeyPolicy());

		// by default the card, but not when there are no keys at all, as before a set has been loaded
		UpdatableVerifyMts7CardFactorySupplier defaults = UpdatableVerifyMts7CardFactorySupplier.newBuilder()
				.withRevokedCards(RevokedCards.notChecked())
				.build();
		assertTrue(defaults.getUnknownIssuerKeyPolicy()
				.isCardToBlame(10, "10:1", ParticipantPublicKeys.newBuilder()
						.withParticipant(participant(11, "Eleven", elevenKey))
						.build(), Instant.now()));
		assertFalse(defaults.getUnknownIssuerKeyPolicy().isCardToBlame(10, "10:1", ParticipantPublicKeys.newBuilder().build(), Instant.now()));
		assertFalse(defaults.getVerifyMts7CardFactory()
				.getUnknownIssuerKeyPolicy()
				.isCardToBlame(10, "10:1", ParticipantPublicKeys.newBuilder().build(), Instant.now()));

		update(defaults, Arrays.asList(participant(11, "Eleven", elevenKey)));
		assertSame(defaults.getUnknownIssuerKeyPolicy(), defaults.getVerifyMts7CardFactory().getUnknownIssuerKeyPolicy());
	}

	@Test
	public void testIssuerKeysSayWhenTheSetWasLoadedFromItsSource() throws Exception {
		Instant loaded = Instant.parse("2026-11-27T12:00:00Z");
		ECKey elevenKey = new ECKeyGenerator(Curve.P_256).keyID("11:1").generate();
		ECKey twelveKey = new ECKeyGenerator(Curve.P_256).keyID("12:1").generate();
		UpdatableVerifyMts7CardFactorySupplier supplier = UpdatableVerifyMts7CardFactorySupplier.newBuilder()
				.withRevokedCards(RevokedCards.notChecked())
				.build();

		// nothing to confirm before a set has been loaded
		supplier.confirmUpToDate(loaded);
		assertNull(supplier.getParticipantPublicKeys().getConfirmedUpToDateAt());

		// without a time, the keys do not say how fresh they are
		update(supplier, Arrays.asList(participant(11, "Eleven", elevenKey)));
		assertNull(supplier.getParticipantPublicKeys().getLoadedFromSourceAt());
		assertNull(supplier.getParticipantPublicKeys().getConfirmedUpToDateAt());

		update(supplier, Arrays.asList(participant(11, "Eleven", elevenKey), participant(12, "Twelve", twelveKey)), loaded);
		ParticipantPublicKeys keys = supplier.getParticipantPublicKeys();
		assertEquals(loaded, keys.getLoadedFromSourceAt());
		assertNull(keys.getCheckedUpToDateAt());
		assertEquals(loaded, keys.getConfirmedUpToDateAt());

		// the same set again: the keys in use are kept, and are still up to date
		update(supplier, Arrays.asList(participant(11, "Eleven", elevenKey), participant(12, "Twelve", twelveKey)), loaded.plusSeconds(60));
		assertSame(keys, supplier.getParticipantPublicKeys());
		assertEquals(loaded, keys.getLoadedFromSourceAt());
		assertEquals(loaded.plusSeconds(60), keys.getCheckedUpToDateAt());

		// the same set again without a time does not confirm anything
		update(supplier, Arrays.asList(participant(11, "Eleven", elevenKey), participant(12, "Twelve", twelveKey)));
		assertEquals(loaded.plusSeconds(60), keys.getConfirmedUpToDateAt());

		// the source says that nothing has changed
		supplier.confirmUpToDate(loaded.plusSeconds(120));
		assertSame(keys, supplier.getParticipantPublicKeys());
		assertEquals(loaded.plusSeconds(120), keys.getConfirmedUpToDateAt());

		// a set which is refused does not confirm the keys in use
		assertThrows(IllegalArgumentException.class, () -> update(supplier, Arrays.asList(participant(11, "Eleven", new ECKey[0])), loaded.plusSeconds(180)));
		assertSame(keys, supplier.getParticipantPublicKeys());
		assertEquals(loaded.plusSeconds(120), keys.getConfirmedUpToDateAt());
	}

	@Test
	public void testPolicyGoesByWhenTheIssuerKeysWereConfirmed() throws Exception {
		Instant now = Instant.parse("2026-11-27T12:00:00Z");
		Duration day = Duration.ofDays(1);
		UnknownIssuerKeyPolicy policy = UnknownIssuerKeyPolicy.blameCardIfConfirmedWithin(day);
		UpdatableVerifyMts7CardFactorySupplier supplier = UpdatableVerifyMts7CardFactorySupplier.newBuilder()
				.withUnknownIssuerKeyPolicy(policy)
				.withRevokedCards(RevokedCards.notChecked())
				.build();
		ECKey elevenKey = new ECKeyGenerator(Curve.P_256).keyID("11:1").generate();

		// a set from a copy which was loaded from the source two days ago: a key which is not in it may be new
		update(supplier, Arrays.asList(participant(11, "Eleven", elevenKey)), now.minus(day).minus(day));
		assertFalse(isCardToBlame(supplier, now));

		// the source says that the set is still up to date
		supplier.confirmUpToDate(now);
		assertTrue(isCardToBlame(supplier, now));
	}

	@Test
	public void testHelpersAreReusedAcrossUpdates() throws Exception {
		UpdatableVerifyMts7CardFactorySupplier supplier = new UpdatableVerifyMts7CardFactorySupplier(null, RevokedCards.notChecked());
		VerifyMts7CardFactory initial = supplier.getVerifyMts7CardFactory();

		update(supplier, Arrays.asList(participant(10, "Ten", key("ten:1"))));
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
				.withRevokedCards(RevokedCards.notChecked())
				.build();
		update(shared, Arrays.asList(participant(11, "Eleven", key("eleven:1"))));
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
