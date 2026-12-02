package no.entur.abt.bob.mts7.core;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Collections;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.api.pm.model.MtbJwkPublic;
import no.entur.abt.bob.api.pm.model.ParticipantMetadata;
import no.entur.abt.bob.mts7.core.pki.ParticipantPublicKeys;

public class UnknownIssuerKeyPolicyTest {

	private static final Instant NOW = Instant.parse("2026-11-27T12:00:00Z");

	@Test
	public void testBlameCardOrKeys() throws Exception {
		assertTrue(UnknownIssuerKeyPolicy.blameCard().isCardToBlame(10, "10:1", keys(), NOW));
		assertFalse(UnknownIssuerKeyPolicy.blameKeys().isCardToBlame(10, "10:1", keys(), NOW));
	}

	@Test
	public void testBlameCardIfKeysLoaded() throws Exception {
		UnknownIssuerKeyPolicy policy = UnknownIssuerKeyPolicy.blameCardIfKeysLoaded();

		// no keys at all: the verifier cannot tell anything about any card
		assertTrue(keys().isEmpty());
		assertFalse(policy.isCardToBlame(10, "10:1", keys(), NOW));

		// a participant without keys is no key either
		ParticipantMetadata withoutKeys = new ParticipantMetadata().pid(11L).organisationName("Eleven").mtbPublicKeys(Collections.emptyList());
		ParticipantPublicKeys none = ParticipantPublicKeys.newBuilder()
				.withParticipant(withoutKeys)
				.build();
		assertTrue(none.isEmpty());
		assertFalse(policy.isCardToBlame(10, "10:1", none, NOW));

		// keys are loaded, and the key of the card is not among them
		ParticipantMetadata withKey = new ParticipantMetadata().pid(11L)
				.organisationName("Eleven")
				.mtbPublicKeys(Collections.singletonList(new MtbJwkPublic().kty("EC").kid("11:1").crv("P-256").x("AAAA").y("AAAA")));
		ParticipantPublicKeys some = ParticipantPublicKeys.newBuilder()
				.withParticipant(withKey)
				.build();
		assertFalse(some.isEmpty());
		assertTrue(policy.isCardToBlame(10, "10:1", some, NOW));
	}

	@Test
	public void testBlameCardIfConfirmedWithin() throws Exception {
		Duration day = Duration.ofDays(1);

		// confirmed recently, so the keys are up to date and the card is to blame
		assertTrue(UnknownIssuerKeyPolicy.blameCardIfConfirmedWithin(day, () -> NOW.minus(Duration.ofHours(1))).isCardToBlame(10, "10:1", keys(), NOW));
		assertTrue(UnknownIssuerKeyPolicy.blameCardIfConfirmedWithin(day, () -> NOW.minus(day)).isCardToBlame(10, "10:1", keys(), NOW));

		// not confirmed for too long, or never, so the keys may be out of date
		assertFalse(UnknownIssuerKeyPolicy.blameCardIfConfirmedWithin(day, () -> NOW.minus(day).minusSeconds(1)).isCardToBlame(10, "10:1", keys(), NOW));
		assertFalse(UnknownIssuerKeyPolicy.blameCardIfConfirmedWithin(day, () -> null).isCardToBlame(10, "10:1", keys(), NOW));

		assertThrows(IllegalArgumentException.class, () -> UnknownIssuerKeyPolicy.blameCardIfConfirmedWithin(Duration.ofSeconds(-1), () -> NOW));

		// a maximum age without a limit: confirmed once is enough
		assertTrue(UnknownIssuerKeyPolicy.blameCardIfConfirmedWithin(ChronoUnit.FOREVER.getDuration(), () -> NOW.minus(day))
				.isCardToBlame(10, "10:1", keys(), NOW));
		assertTrue(UnknownIssuerKeyPolicy.blameCardIfConfirmedWithin(Duration.ofSeconds(Long.MAX_VALUE), () -> Instant.EPOCH)
				.isCardToBlame(10, "10:1", keys(), NOW));
		assertFalse(UnknownIssuerKeyPolicy.blameCardIfConfirmedWithin(ChronoUnit.FOREVER.getDuration(), () -> null).isCardToBlame(10, "10:1", keys(), NOW));
	}

	@Test
	public void testBlameCardIfTheKeysWereConfirmedWithin() throws Exception {
		Duration day = Duration.ofDays(1);
		UnknownIssuerKeyPolicy policy = UnknownIssuerKeyPolicy.blameCardIfConfirmedWithin(day);

		// keys which do not say when they were loaded may be out of date
		assertFalse(policy.isCardToBlame(10, "10:1", keys(), NOW));

		// loaded from the source recently, so the card is to blame
		assertTrue(policy.isCardToBlame(10, "10:1", ParticipantPublicKeys.newBuilder()
				.withLoadedFromSourceAt(NOW.minus(day))
				.build(), NOW));

		// loaded from the source too long ago, however recently the keys were built here (as from a copy which was stored earlier)
		ParticipantPublicKeys old = ParticipantPublicKeys.newBuilder()
				.withLoadedFromSourceAt(NOW.minus(day).minusSeconds(1))
				.withLoadedLocallyAt(NOW)
				.build();
		assertFalse(policy.isCardToBlame(10, "10:1", old, NOW));

		// until the source says that they are still up to date: the same policy and the same keys
		old.confirmUpToDate(NOW.minus(Duration.ofHours(1)));
		assertTrue(policy.isCardToBlame(10, "10:1", old, NOW));

		assertThrows(IllegalArgumentException.class, () -> UnknownIssuerKeyPolicy.blameCardIfConfirmedWithin(Duration.ofSeconds(-1)));
	}

	@Test
	public void testAnd() throws Exception {
		UnknownIssuerKeyPolicy card = UnknownIssuerKeyPolicy.blameCard();
		UnknownIssuerKeyPolicy keys = UnknownIssuerKeyPolicy.blameKeys();

		assertTrue(card.and(card).isCardToBlame(10, "10:1", keys(), NOW));
		assertFalse(card.and(keys).isCardToBlame(10, "10:1", keys(), NOW));
		assertFalse(keys.and(card).isCardToBlame(10, "10:1", keys(), NOW));
	}

	private static ParticipantPublicKeys keys() throws Exception {
		return ParticipantPublicKeys.newBuilder()
				.build();
	}

}
