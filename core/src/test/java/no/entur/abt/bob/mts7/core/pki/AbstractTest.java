package no.entur.abt.bob.mts7.core.pki;

import static org.junit.jupiter.api.Assertions.assertFalse;

import java.io.InputStream;
import java.math.BigInteger;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;

import org.junit.jupiter.api.BeforeEach;

import com.fasterxml.jackson.databind.ObjectMapper;

import no.entur.abt.bob.api.pm.model.ParticipantMetadata;

public abstract class AbstractTest {

	protected ObjectMapper mapper = new ObjectMapper();

	protected List<ParticipantMetadata> participantMetadata;

	protected ParticipantPublicKeys participantPublicKeys;

	protected IccPublicKeyFactory factory = new IccPublicKeyFactory();

	@BeforeEach
	public void setup() throws Exception {
		InputStream is = getClass().getResourceAsStream("/participantMetadata.json");

		participantMetadata = Arrays.asList(mapper.readValue(is, ParticipantMetadata[].class));
		assertFalse(participantMetadata.isEmpty());

		participantPublicKeys = ParticipantPublicKeys.newBuilder()
				.withParticipants(participantMetadata)
				.build();
	}

	/**
	 * @param value  a number which is not negative
	 * @param length the number of bytes: the number with zeroes in front, or its last bytes if it is longer
	 * @return base64url without padding, as in a JWK
	 */

	protected static String base64Url(BigInteger value, int length) {
		byte[] bytes = value.toByteArray();
		byte[] result = new byte[length];
		int copy = Math.min(bytes.length, length);
		System.arraycopy(bytes, bytes.length - copy, result, length - copy, copy);
		return Base64.getUrlEncoder().withoutPadding().encodeToString(result);
	}
}
