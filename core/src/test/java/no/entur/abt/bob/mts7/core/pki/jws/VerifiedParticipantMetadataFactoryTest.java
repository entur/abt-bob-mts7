package no.entur.abt.bob.mts7.core.pki.jws;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;

import org.junit.jupiter.api.Test;

import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;

import no.entur.abt.bob.api.pm.model.ParticipantMetadata;
import no.entur.abt.bob.mts7.core.exception.UnableToConstructIssuerKeyException;
import no.entur.abt.bob.mts7.core.exception.UnableToVerifyParticipantMetadataException;
import no.entur.abt.bob.mts7.core.pki.ParticipantPublicKeys;

public class VerifiedParticipantMetadataFactoryTest {

	private static final long VALID = Instant.parse("2026-11-20T00:00:00Z").toEpochMilli();

	private final VerifiedParticipantMetadataFactory factory;
	private final String jws;

	public VerifiedParticipantMetadataFactoryTest() throws Exception {
		jws = read("/participantMetadataJws.json");
		factory = new VerifiedParticipantMetadataFactory(new ParticipantMetadataJwsParser(),
				new ParticipantMetadataJwsVerifier(JWKSet.parse(read("/samtrafiken-prod.json"))));
	}

	@Test
	public void createVerified() throws Exception {
		VerifiedParticipantMetadata verified = factory.create(jws, VALID);

		assertFalse(verified.getParticipantMetadata().isEmpty());
		assertEquals(10, verified.getParticipantMetadata().get(0).getPid());
		assertEquals(2, verified.getVerifiedHeaders().size());
		assertEquals(1794996182L, verified.getSerial());
		assertEquals(Instant.parse("2026-11-25T10:03:02Z"), verified.getNotValidAfter());
		assertEquals(2, verified.getJws().getSignatures().size());
	}

	@Test
	public void parseStoredPayloadWithoutJws() throws Exception {
		VerifiedParticipantMetadata verified = factory.create(jws, VALID);
		byte[] payload = verified.getJws().getPayload().toBytes();

		assertEquals(verified.getParticipantMetadata().size(), new ParticipantMetadataJwsParser().parseParticipantMetadata(payload).size());
		assertThrows(UnableToVerifyParticipantMetadataException.class,
				() -> new ParticipantMetadataJwsParser().parseParticipantMetadata("nope".getBytes(StandardCharsets.UTF_8)));
	}

	@Test
	public void parsePayloadWithUnknownProperties() throws Exception {
		String payload = "[{\"pid\":10,\"organisationName\":\"Test\",\"futureField\":\"value\","
				+ "\"mtbPublicKeys\":[{\"kty\":\"EC\",\"kid\":\"10:1\",\"crv\":\"P-256\",\"x\":\"AAAA\",\"y\":\"AAAA\",\"futureKeyField\":true}]}]";

		assertEquals(1, new ParticipantMetadataJwsParser().parseParticipantMetadata(payload.getBytes(StandardCharsets.UTF_8)).size());
	}

	@Test
	public void unknownValueAtOneParticipantDoesNotStopTheOthers() throws Exception {
		ECKey key = new ECKeyGenerator(Curve.P_256).keyID("10:1").generate();
		String payload = "[{\"pid\":20,\"organisationName\":\"Twenty\",\"interfaceEndpoints\":"
				+ "[{\"endpointId\":1,\"version\":1,\"type\":\"something new\",\"uri\":\"https://example.com\"}]},"
				+ "{\"pid\":10,\"organisationName\":\"Ten\",\"mtbPublicKeys\":[" + key.toPublicJWK().toJSONString() + "]}]";

		List<ParticipantMetadata> participants = new ParticipantMetadataJwsParser().parseParticipantMetadata(payload.getBytes(StandardCharsets.UTF_8));

		assertEquals(2, participants.size());
		assertNotNull(ParticipantPublicKeys.newBuilder().withParticipants(participants).build().getIssuerPublicKey(10, "10:1"));
	}

	@Test
	public void keyWithUnknownSignatureConstraintCannotBeUsed() throws Exception {
		// rather than as a key without a constraint, which would then be accepted for cards
		String key = new ECKeyGenerator(Curve.P_256).keyID("10:1").generate().toPublicJWK().toJSONString();
		String constrained = key.replaceFirst("\\{", "{\"bob_sc\":\"something new\",").replace("10:1", "10:2");
		String payload = "[{\"pid\":10,\"organisationName\":\"Ten\",\"mtbPublicKeys\":[" + key + "," + constrained + "]}]";

		ParticipantPublicKeys keys = ParticipantPublicKeys.newBuilder()
				.withParticipants(new ParticipantMetadataJwsParser().parseParticipantMetadata(payload.getBytes(StandardCharsets.UTF_8)))
				.build();

		assertNotNull(keys.getIssuerPublicKey(10, "10:1"));
		assertThrows(UnableToConstructIssuerKeyException.class, () -> keys.getIssuerPublicKey(10, "10:2"));
		// known, so that a card with it is not to blame
		assertTrue(keys.hasIssuerPublicKey(10, "10:2"));
	}

	@Test
	public void rejectGarbage() {
		assertThrows(UnableToVerifyParticipantMetadataException.class, () -> factory.create("not json", VALID));
	}

	@Test
	public void rejectNotVerified() {
		long expired = Instant.parse("2026-11-26T00:00:00Z").toEpochMilli();

		assertThrows(UnableToVerifyParticipantMetadataException.class, () -> factory.create(jws, expired));
	}

	private String read(String resource) throws Exception {
		try (InputStream is = getClass().getResourceAsStream(resource)) {
			return new String(com.nimbusds.jose.util.IOUtils.readInputStreamToString(is, StandardCharsets.UTF_8));
		}
	}

}
