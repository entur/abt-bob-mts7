package no.entur.abt.bob.mts7.core;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.Collections;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.api.pm.model.MtbJwkPublic;
import no.entur.abt.bob.api.pm.model.ParticipantMetadata;
import no.entur.abt.bob.mts7.core.pki.ParticipantPublicKeys;

public class UnknownIssuerKeyPolicyTest {

	private static final Instant NOW = Instant.parse("2026-11-27T12:00:00Z");

	@Test
	public void testBlameKeys() throws Exception {
		assertFalse(UnknownIssuerKeyPolicy.blameKeys().isCardToBlame(10, "10:1", loadedAt(NOW), NOW));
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
		UnknownIssuerKeyPolicy policy = UnknownIssuerKeyPolicy.blameCardIfConfirmedWithin(day);

		// confirmed recently, so the keys are up to date and the card is to blame
		assertTrue(policy.isCardToBlame(10, "10:1", loadedAt(NOW.minus(Duration.ofHours(1))), NOW));
		assertTrue(policy.isCardToBlame(10, "10:1", loadedAt(NOW.minus(day)), NOW));

		// never, or not for too long, so the keys may be out of date
		assertFalse(policy.isCardToBlame(10, "10:1", loadedAt(null), NOW));
		ParticipantPublicKeys old = loadedAt(NOW.minus(day).minusSeconds(1));
		assertFalse(policy.isCardToBlame(10, "10:1", old, NOW));

		// until the source says that they are still up to date: the same policy and the same keys
		old.confirmUpToDate(NOW.minus(Duration.ofHours(1)));
		assertTrue(policy.isCardToBlame(10, "10:1", old, NOW));

		// no keys at all, however recently that was confirmed: the verifier cannot tell anything about any card
		assertFalse(policy.isCardToBlame(10, "10:1", ParticipantPublicKeys.newBuilder().withConfirmedUpToDateAt(NOW).build(), NOW));

		assertThrows(IllegalArgumentException.class, () -> UnknownIssuerKeyPolicy.blameCardIfConfirmedWithin(Duration.ofSeconds(-1)));
	}

	@Test
	public void testBlameCardIfConfirmedWithoutLimit() throws Exception {
		// confirmed once is enough
		for (Duration maximumAge : Arrays.asList(ChronoUnit.FOREVER.getDuration(), Duration.ofSeconds(Long.MAX_VALUE))) {
			UnknownIssuerKeyPolicy policy = UnknownIssuerKeyPolicy.blameCardIfConfirmedWithin(maximumAge);
			assertTrue(policy.isCardToBlame(10, "10:1", loadedAt(Instant.EPOCH), NOW));
			assertFalse(policy.isCardToBlame(10, "10:1", loadedAt(null), NOW));
		}
	}

	// keys of another issuer than that of the card
	private static ParticipantPublicKeys loadedAt(Instant loadedAt) throws Exception {
		return ParticipantPublicKeys.newBuilder()
				.withParticipant(new ParticipantMetadata().pid(11L)
						.organisationName("Eleven")
						.mtbPublicKeys(Collections.singletonList(new MtbJwkPublic().kty("EC").kid("11:1").crv("P-256").x("AAAA").y("AAAA"))))
				.withConfirmedUpToDateAt(loadedAt)
				.build();
	}

	private static ParticipantPublicKeys keys() throws Exception {
		return ParticipantPublicKeys.newBuilder().build();
	}

}
