package no.entur.abt.bob.mts7.core.pki;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.ObjectMapper;

import no.entur.abt.bob.api.pm.model.MtbJwkPublic;
import no.entur.abt.bob.api.pm.model.ParticipantMetadata;
import no.entur.abt.bob.mts7.core.exception.UnableToConstructIssuerKeyException;

public class ParticipantPublicKeysTest {

	@Test
	public void parseMetadataWithSignatureConstraintAndAuthtokenKeys() throws Exception {
		ParticipantMetadata[] parsed;
		try (InputStream is = getClass().getResourceAsStream("/participantMetadataSignatureConstraint.json")) {
			parsed = new ObjectMapper().readValue(is, ParticipantMetadata[].class);
		}

		assertEquals(MtbJwkPublic.BobScEnum.TICKET, parsed[0].getMtbPublicKeys().get(0).getBobSc());
		assertEquals(1, parsed[0].getAuthtokenPublicKeys().size());

		ParticipantPublicKeys keys = ParticipantPublicKeys.newBuilder()
				.withParticipants(Arrays.asList(parsed))
				.build();
		assertNotNull(keys);
	}

	@Test
	public void parseRootCertififcates() throws Exception {
		ObjectMapper mapper = new ObjectMapper();

		InputStream is = getClass().getResourceAsStream("/participantMetadata.json");

		List<ParticipantMetadata> participantMetadata = Arrays.asList(mapper.readValue(is, ParticipantMetadata[].class));
		assertFalse(participantMetadata.isEmpty());

		ParticipantPublicKeys participantPublicKeys = ParticipantPublicKeys.newBuilder()
				.withParticipants(participantMetadata)
				.build();

		for (ParticipantMetadata p : participantMetadata) {
			List<MtbJwkPublic> mtbPublicKeys = p.getMtbPublicKeys();

			for (MtbJwkPublic key : mtbPublicKeys) {
				IssuerPublicKey issuerPublicKey = participantPublicKeys.getIssuerPublicKey(p.getPid(), key.getKid());

				assertNotNull(issuerPublicKey);
			}
		}

	}

	private List<ParticipantMetadata> readParticipantMetadata() throws Exception {
		InputStream is = getClass().getResourceAsStream("/participantMetadata.json");

		List<ParticipantMetadata> participantMetadata = Arrays.asList(new ObjectMapper().readValue(is, ParticipantMetadata[].class));
		assertFalse(participantMetadata.isEmpty());

		return participantMetadata;
	}

	@Test
	public void testKeysAreACopyOfTheMap() throws Exception {
		// the keys are shared between threads, so a change to the map which they were made with is not a change to them
		ParticipantPublicKeys built = ParticipantPublicKeys.newBuilder()
				.withParticipants(readParticipantMetadata())
				.build();
		Map<Long, ParticipantPublicKeys.Issuer> map = new HashMap<>();
		for (ParticipantPublicKeys.Issuer issuer : built.getIssuers()) {
			map.put(issuer.getPid(), issuer);
		}
		Set<Long> participantIds = new HashSet<>(map.keySet());
		assertFalse(participantIds.isEmpty());

		ParticipantPublicKeys keys = new ParticipantPublicKeys(map);
		map.clear();

		assertEquals(participantIds, keys.getParticipantIds());
	}

	@Test
	public void testKeyIsCreatedOnce() throws Exception {
		ParticipantPublicKeys participantPublicKeys = ParticipantPublicKeys.newBuilder()
				.withParticipants(readParticipantMetadata())
				.build();

		// the same key is returned, so that it is reused
		assertSame(participantPublicKeys.getIssuerPublicKey(10, "10:20230213"), participantPublicKeys.getIssuerPublicKey(10, "10:20230213"));
		assertNotSame(participantPublicKeys.getIssuerPublicKey(10, "10:20230213"), participantPublicKeys.getIssuerPublicKey(10, "LjoSsfxuTA"));
	}

	@Test
	public void testUnknownKeys() throws Exception {
		ParticipantPublicKeys participantPublicKeys = ParticipantPublicKeys.newBuilder()
				.withParticipants(readParticipantMetadata())
				.build();

		assertEquals(null, participantPublicKeys.getIssuerPublicKey(10, "unknown"));
		assertEquals(null, participantPublicKeys.getIssuerPublicKey(-1, "10:20230213"));
	}

	@Test
	public void testInvalidKeyIsReportedEveryTimeItIsUsed() throws Exception {
		List<ParticipantMetadata> participantMetadata = new ArrayList<>(readParticipantMetadata());

		// not a point on the curve
		MtbJwkPublic invalid = new MtbJwkPublic().kty("EC").kid("99:invalid").crv("P-256").x("AAAA").y("AAAA");
		participantMetadata.add(new ParticipantMetadata().pid(99L).organisationName("Invalid").addMtbPublicKeysItem(invalid));

		ParticipantPublicKeys participantPublicKeys = ParticipantPublicKeys.newBuilder()
				.withParticipants(participantMetadata)
				.build();

		// the other keys are fine
		assertNotNull(participantPublicKeys.getIssuerPublicKey(10, "10:20230213"));

		assertThrows(UnableToConstructIssuerKeyException.class, () -> participantPublicKeys.getIssuerPublicKey(99, "99:invalid"));
		assertThrows(UnableToConstructIssuerKeyException.class, () -> participantPublicKeys.getIssuerPublicKey(99, "99:invalid"));
	}

	@Test
	public void testParticipantsAndKeys() throws Exception {
		List<ParticipantMetadata> participantMetadata = readParticipantMetadata();

		ParticipantPublicKeys participantPublicKeys = ParticipantPublicKeys.newBuilder()
				.withParticipants(participantMetadata)
				.build();

		Set<Long> participantIds = participantPublicKeys.getParticipantIds();
		assertEquals(participantMetadata.size(), participantIds.size());
		assertTrue(participantIds.contains(10L));

		ParticipantPublicKeys.Issuer issuer = participantPublicKeys.getIssuer(10);
		assertEquals("Sk\u00e5netrafiken", issuer.getName());
		assertTrue(issuer.getKeyIds().contains("10:20230213"));
		assertTrue(issuer.getKeyIds().contains("LjoSsfxuTA"));

		assertNull(participantPublicKeys.getIssuer(-1));

		// copies
		participantIds.clear();
		issuer.getKeyIds().clear();

		assertFalse(participantPublicKeys.getParticipantIds().isEmpty());
		assertFalse(participantPublicKeys.getIssuer(10).getKeyIds().isEmpty());
	}

	/**
	 * Factory which does not support the type of key, i.e. returns null.
	 */

	private static class UnsupportedKeyFactory extends IssuerSignatureFactory {

		int calls;

		UnsupportedKeyFactory() throws Exception {
			super();
		}

		@Override
		public IssuerPublicKey createIssuerPublicKey(long pid, MtbJwkPublic jwkPublic) {
			calls++;
			return null;
		}
	}

	@Test
	public void testUnsupportedKeyIsRemembered() throws Exception {
		UnsupportedKeyFactory factory = new UnsupportedKeyFactory();

		Map<String, ParticipantPublicKeys.IssuerKey> keys = new HashMap<>();
		keys.put("99:unsupported", new ParticipantPublicKeys.IssuerKey(new MtbJwkPublic().kty("EC").kid("99:unsupported")));

		Map<Long, ParticipantPublicKeys.Issuer> issuers = new HashMap<>();
		issuers.put(99L, new ParticipantPublicKeys.Issuer("Unsupported", 99L, keys, factory));

		ParticipantPublicKeys participantPublicKeys = new ParticipantPublicKeys(issuers);

		// no key, which is as for unknown keys
		assertEquals(null, participantPublicKeys.getIssuerPublicKey(99, "99:unsupported"));
		assertEquals(null, participantPublicKeys.getIssuerPublicKey(99, "99:unsupported"));

		// and the answer is remembered, so that it does not have to be worked out again for every card
		assertEquals(1, factory.calls);
	}

	/**
	 * Factory which counts the keys it creates.
	 */

	private static class CountingKeyFactory extends IssuerSignatureFactory {

		final AtomicInteger calls = new AtomicInteger();

		CountingKeyFactory() throws Exception {
			super();
		}

		@Override
		public IssuerPublicKey createIssuerPublicKey(long pid, MtbJwkPublic jwkPublic) throws UnableToConstructIssuerKeyException {
			calls.incrementAndGet();
			return super.createIssuerPublicKey(pid, jwkPublic);
		}
	}

	private static ParticipantPublicKeys participantPublicKeys(List<ParticipantMetadata> participants, IssuerSignatureFactory factory) {
		Map<Long, ParticipantPublicKeys.Issuer> issuers = new HashMap<>();
		for (ParticipantMetadata participant : participants) {
			Map<String, ParticipantPublicKeys.IssuerKey> keys = new HashMap<>();
			for (MtbJwkPublic jwk : participant.getMtbPublicKeys()) {
				keys.put(jwk.getKid(), new ParticipantPublicKeys.IssuerKey(jwk));
			}
			issuers.put(participant.getPid(), new ParticipantPublicKeys.Issuer(participant.getOrganisationName(), participant.getPid(), keys, factory));
		}
		return new ParticipantPublicKeys(issuers);
	}

	@Test
	public void testCreateIssuerPublicKeys() throws Exception {
		List<ParticipantMetadata> participantMetadata = readParticipantMetadata();
		int keys = participantMetadata.stream().mapToInt(participant -> participant.getMtbPublicKeys().size()).sum();

		CountingKeyFactory factory = new CountingKeyFactory();
		ParticipantPublicKeys participantPublicKeys = participantPublicKeys(participantMetadata, factory);

		assertEquals(0, participantPublicKeys.createKeys());
		assertEquals(keys, factory.calls.get());

		// all of the keys were created, so none is created when it is used
		for (ParticipantPublicKeys.Issuer issuer : participantPublicKeys.getIssuers()) {
			for (String kid : issuer.getKeyIds()) {
				assertNotNull(participantPublicKeys.getIssuerPublicKey(issuer.getPid(), kid));
			}
			assertEquals(List.of(), issuer.getUnsupportedKeys());
		}
		assertEquals(keys, factory.calls.get());

		// and not again
		assertEquals(0, participantPublicKeys.createKeys());
		assertEquals(keys, factory.calls.get());
	}

	@Test
	public void testIssuers() throws Exception {
		List<ParticipantMetadata> participantMetadata = readParticipantMetadata();
		ParticipantPublicKeys participantPublicKeys = ParticipantPublicKeys.newBuilder()
				.withParticipants(participantMetadata)
				.build();

		List<ParticipantPublicKeys.Issuer> issuers = participantPublicKeys.getIssuers();

		assertEquals(participantMetadata.size(), issuers.size());
		for (int i = 1; i < issuers.size(); i++) {
			assertTrue(issuers.get(i - 1).getPid() < issuers.get(i).getPid(), "ordered by participant id");
		}
		for (ParticipantPublicKeys.Issuer issuer : issuers) {
			assertSame(issuer, participantPublicKeys.getIssuer(issuer.getPid()));
		}

		// a copy
		issuers.clear();
		assertEquals(participantMetadata.size(), participantPublicKeys.getIssuers().size());
	}

	@Test
	public void testUnsupportedKeys() throws Exception {
		Map<String, ParticipantPublicKeys.IssuerKey> keys = new HashMap<>();
		keys.put("99:unsupported", new ParticipantPublicKeys.IssuerKey(new MtbJwkPublic().kty("EC").kid("99:unsupported")));
		keys.put("99:also unsupported", new ParticipantPublicKeys.IssuerKey(new MtbJwkPublic().kty("EC").kid("99:also unsupported")));

		Map<Long, ParticipantPublicKeys.Issuer> issuers = new HashMap<>();
		issuers.put(99L, new ParticipantPublicKeys.Issuer("Unsupported", 99L, keys, new UnsupportedKeyFactory()));
		ParticipantPublicKeys participantPublicKeys = new ParticipantPublicKeys(issuers);

		ParticipantPublicKeys.Issuer issuer = participantPublicKeys.getIssuer(99);

		// not known until the keys are created
		assertEquals(List.of(), issuer.getUnsupportedKeys());

		// both are invalid
		assertEquals(2, participantPublicKeys.createKeys());

		List<String> unsupported = new ArrayList<>();
		for (ParticipantPublicKeys.IssuerKey key : issuer.getUnsupportedKeys()) {
			unsupported.add(key.getKeyId());
		}
		assertEquals(List.of("99:also unsupported", "99:unsupported"), unsupported);
	}

	@Test
	public void testKeysWhichCannotBeCreated() throws Exception {
		List<ParticipantMetadata> participantMetadata = new ArrayList<>(readParticipantMetadata());

		// not a point on the curve
		MtbJwkPublic invalid = new MtbJwkPublic().kty("EC").kid("99:invalid").crv("P-256").x("AAAA").y("AAAA");
		participantMetadata.add(new ParticipantMetadata().pid(99L).organisationName("Invalid").addMtbPublicKeysItem(invalid));

		ParticipantPublicKeys participantPublicKeys = ParticipantPublicKeys.newBuilder()
				.withParticipants(participantMetadata)
				.build();

		assertEquals(1, participantPublicKeys.createKeys());

		// which one
		List<UnableToConstructIssuerKeyException> failures = participantPublicKeys.getIssuer(99).createKeys();
		assertEquals(1, failures.size());
		assertEquals("Unable to create key 99:invalid for participant 99", failures.get(0).getMessage());
		assertTrue(failures.get(0).getCause() instanceof UnableToConstructIssuerKeyException);
		// a key which cannot be created is not a key whose type is not supported
		assertEquals(List.of(), participantPublicKeys.getIssuer(99).getUnsupportedKeys());
	}

	/**
	 * Factory which cannot create any key, as for key material which is not valid.
	 */

	private static class FailingKeyFactory extends IssuerSignatureFactory {

		final AtomicInteger calls = new AtomicInteger();

		FailingKeyFactory() throws Exception {
			super();
		}

		@Override
		public IssuerPublicKey createIssuerPublicKey(long pid, MtbJwkPublic jwkPublic) throws UnableToConstructIssuerKeyException {
			calls.incrementAndGet();
			throw new UnableToConstructIssuerKeyException("Broken");
		}
	}

	@Test
	public void testFailureIsRemembered() throws Exception {
		FailingKeyFactory factory = new FailingKeyFactory();

		Map<String, ParticipantPublicKeys.IssuerKey> keys = new HashMap<>();
		keys.put("99:broken", new ParticipantPublicKeys.IssuerKey(new MtbJwkPublic().kty("EC").kid("99:broken")));
		Map<Long, ParticipantPublicKeys.Issuer> issuers = new HashMap<>();
		issuers.put(99L, new ParticipantPublicKeys.Issuer("Broken", 99L, keys, factory));
		ParticipantPublicKeys participantPublicKeys = new ParticipantPublicKeys(issuers);

		UnableToConstructIssuerKeyException first = assertThrows(UnableToConstructIssuerKeyException.class,
				() -> participantPublicKeys.getIssuerPublicKey(99, "99:broken"));
		UnableToConstructIssuerKeyException second = assertThrows(UnableToConstructIssuerKeyException.class,
				() -> participantPublicKeys.getIssuerPublicKey(99, "99:broken"));

		// tried once, and reported every time, with the same cause
		assertEquals(1, factory.calls.get());
		assertNotSame(first, second);
		assertSame(first.getCause(), second.getCause());
		assertEquals("Unable to create key 99:broken for participant 99", first.getMessage());
		assertEquals("Broken", first.getCause().getMessage());
		assertTrue(keys.get("99:broken").hasFailure());

		// invalid, but not a key whose type is not supported
		assertEquals(1, participantPublicKeys.createKeys());
		assertEquals(1, factory.calls.get());
		assertEquals(List.of(), participantPublicKeys.getIssuer(99).getUnsupportedKeys());
	}

	@Test
	public void testTimesAreNotKnownUnlessGiven() throws Exception {
		Instant before = Instant.now();
		ParticipantPublicKeys keys = ParticipantPublicKeys.newBuilder().build();

		assertNull(keys.getLoadedFromSourceAt());
		assertNull(keys.getCheckedUpToDateAt());
		assertNull(keys.getConfirmedUpToDateAt());

		// built now
		assertFalse(keys.getLoadedLocallyAt().isBefore(before));
		assertFalse(keys.getLoadedLocallyAt().isAfter(Instant.now()));
	}

	@Test
	public void testConfirmedUpToDateIsTheLaterOfLoadedFromSourceAndCheckedUpToDate() throws Exception {
		Instant loaded = Instant.parse("2026-11-27T12:00:00Z");
		Instant local = loaded.plusSeconds(3600);

		ParticipantPublicKeys keys = ParticipantPublicKeys.newBuilder()
				.withLoadedFromSourceAt(loaded)
				.withLoadedLocallyAt(local)
				.build();
		assertEquals(loaded, keys.getLoadedFromSourceAt());
		assertEquals(local, keys.getLoadedLocallyAt());
		assertNull(keys.getCheckedUpToDateAt());
		// building the keys here does not confirm them
		assertEquals(loaded, keys.getConfirmedUpToDateAt());

		// a check from before the keys were loaded does not count for more than loading them
		keys.confirmUpToDate(loaded.minusSeconds(60));
		assertEquals(loaded.minusSeconds(60), keys.getCheckedUpToDateAt());
		assertEquals(loaded, keys.getConfirmedUpToDateAt());

		keys.confirmUpToDate(loaded.plusSeconds(60));
		assertEquals(loaded.plusSeconds(60), keys.getCheckedUpToDateAt());
		assertEquals(loaded.plusSeconds(60), keys.getConfirmedUpToDateAt());
		assertEquals(loaded, keys.getLoadedFromSourceAt());

		// never back in time
		keys.confirmUpToDate(loaded.plusSeconds(30));
		assertEquals(loaded.plusSeconds(60), keys.getCheckedUpToDateAt());

		assertThrows(NullPointerException.class, () -> keys.confirmUpToDate(null));
	}

	@Test
	public void testCheckedUpToDateWithoutLoadedFromSource() throws Exception {
		Instant checked = Instant.parse("2026-11-27T12:00:00Z");

		ParticipantPublicKeys keys = ParticipantPublicKeys.newBuilder().build();
		keys.confirmUpToDate(checked);

		assertNull(keys.getLoadedFromSourceAt());
		assertEquals(checked, keys.getConfirmedUpToDateAt());
	}
	@Test
	public void testParticipantAfterParticipantsWhichCannotBeModified() throws Exception {
		ParticipantMetadata first = new ParticipantMetadata().pid(10L).organisationName("First");
		ParticipantMetadata second = new ParticipantMetadata().pid(11L).organisationName("Second");

		// a list which cannot be added to, as from parsing the participant metadata
		List<ParticipantMetadata> participants = Collections.unmodifiableList(Arrays.asList(first));

		ParticipantPublicKeys keys = ParticipantPublicKeys.newBuilder()
				.withParticipants(participants)
				.withParticipant(second)
				.build();

		assertEquals(new HashSet<>(Arrays.asList(10L, 11L)), keys.getParticipantIds());
	}

	@Test
	public void testParticipantIsNotAddedToTheListOfTheCaller() throws Exception {
		ParticipantMetadata first = new ParticipantMetadata().pid(10L).organisationName("First");
		ParticipantMetadata second = new ParticipantMetadata().pid(11L).organisationName("Second");

		List<ParticipantMetadata> participants = new ArrayList<>();
		participants.add(first);

		ParticipantPublicKeys keys = ParticipantPublicKeys.newBuilder()
				.withParticipants(participants)
				.withParticipant(second)
				.build();

		assertEquals(new HashSet<>(Arrays.asList(10L, 11L)), keys.getParticipantIds());
		// the list of the caller is as it was
		assertEquals(1, participants.size());
	}

	@Test
	public void testNullMtbPublicKeysAndNullIdentifiersAreHandledSafely() throws Exception {
		ParticipantMetadata withNullKeys = new ParticipantMetadata().pid(10L).organisationName("NoKeys").mtbPublicKeys(null);
		ParticipantMetadata withNullKidAndNullJwk = new ParticipantMetadata().pid(11L).organisationName("NullKid")
				.addMtbPublicKeysItem(null)
				.addMtbPublicKeysItem(new MtbJwkPublic().kty("EC").kid(null));
		ParticipantMetadata withNullPid = new ParticipantMetadata().pid(null).organisationName("NullPid")
				.addMtbPublicKeysItem(new MtbJwkPublic().kty("EC").kid("dropped"));

		PrintStream originalErr = System.err;
		ByteArrayOutputStream captured = new ByteArrayOutputStream();
		ParticipantPublicKeys keys;
		try {
			System.setErr(new PrintStream(captured, true, StandardCharsets.UTF_8.name()));
			keys = ParticipantPublicKeys.newBuilder()
					.withParticipants(Arrays.asList(withNullKeys, withNullKidAndNullJwk, withNullPid, null))
					.build();
		} finally {
			System.setErr(originalErr);
		}

		assertEquals(new HashSet<>(Arrays.asList(10L, 11L)), keys.getParticipantIds());
		assertTrue(keys.getIssuer(10).getKeyIds().isEmpty());
		assertTrue(keys.getIssuer(11).getKeyIds().isEmpty());
		assertEquals(0, keys.createKeys());
		assertTrue(keys.isEmpty());

		String logs = captured.toString(StandardCharsets.UTF_8.name());
		assertTrue(logs.contains("Dropping null public key for participant 11"), logs);
		assertTrue(logs.contains("Dropping public key with null kid (kty=EC) for participant 11"), logs);
		assertTrue(logs.contains("Skipping participant 'NullPid' with null pid (dropping 1 public key(s))"), logs);
		assertTrue(logs.contains("Skipping null participant metadata entry"), logs);
	}

	@Test
	public void testDuplicateKidAndDuplicatePidLogWarnings() throws Exception {
		ParticipantMetadata first = new ParticipantMetadata().pid(12L).organisationName("First")
				.addMtbPublicKeysItem(new MtbJwkPublic().kty("EC").kid("dup-kid"))
				.addMtbPublicKeysItem(new MtbJwkPublic().kty("EC").kid("dup-kid"));
		ParticipantMetadata second = new ParticipantMetadata().pid(12L).organisationName("Second")
				.addMtbPublicKeysItem(new MtbJwkPublic().kty("EC").kid("replacement-kid"));

		PrintStream originalErr = System.err;
		ByteArrayOutputStream captured = new ByteArrayOutputStream();
		ParticipantPublicKeys keys;
		try {
			System.setErr(new PrintStream(captured, true, StandardCharsets.UTF_8.name()));
			keys = ParticipantPublicKeys.newBuilder()
					.withParticipants(Arrays.asList(first, second))
					.build();
		} finally {
			System.setErr(originalErr);
		}

		assertEquals(Collections.singleton(12L), keys.getParticipantIds());
		assertEquals(Collections.singleton("replacement-kid"), keys.getIssuer(12).getKeyIds());

		String logs = captured.toString(StandardCharsets.UTF_8.name());
		assertTrue(logs.contains("Duplicate public key kid 'dup-kid' for participant 12; replacing previous key"), logs);
		assertTrue(logs.contains("Duplicate participant metadata for pid 12 ('Second'); replacing previous participant with 1 public key(s)"), logs);
	}

}
