package no.entur.abt.bob.mts7.core.pki.jws;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.time.Instant;
import java.util.Arrays;

import org.junit.jupiter.api.Test;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;

public class VerifiedParticipantMetadataTest {

	@Test
	public void metadataIsValidForAsLongAsOneOfItsSignatures() {
		JWSHeader first = new JWSHeader.Builder(JWSAlgorithm.ES256).customParam("notvalidafter", "20261125T100302Z").build();
		JWSHeader second = new JWSHeader.Builder(JWSAlgorithm.RS256).customParam("notvalidafter", "20261126T100302Z").build();
		JWSHeader unlimited = new JWSHeader(JWSAlgorithm.RS256);

		assertEquals(Instant.parse("2026-11-26T10:03:02Z"), new VerifiedParticipantMetadata(null, null, Arrays.asList(first, second)).getNotValidAfter());
		assertNull(new VerifiedParticipantMetadata(null, null, Arrays.asList(first, unlimited)).getNotValidAfter());
	}

}
