package no.entur.abt.bob.mts7.core.pki.jws;

import java.time.Instant;
import java.util.List;

import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSObjectJSON;

import no.entur.abt.bob.api.pm.model.ParticipantMetadata;
import no.entur.abt.bob.mts7.api.Mts8Timestamp;

/**
 * Participant metadata of which the signature has been verified.
 */

public class VerifiedParticipantMetadata {

	private final List<ParticipantMetadata> participantMetadata;
	private final JWSObjectJSON jws;
	private final List<JWSHeader> verifiedHeaders;

	public VerifiedParticipantMetadata(List<ParticipantMetadata> participantMetadata, JWSObjectJSON jws, List<JWSHeader> verifiedHeaders) {
		this.participantMetadata = participantMetadata;
		this.jws = jws;
		this.verifiedHeaders = verifiedHeaders;
	}

	public List<ParticipantMetadata> getParticipantMetadata() {
		return participantMetadata;
	}

	/**
	 * The serial of the metadata, which is higher the newer the metadata is (<code>serial</code> in the header of a signature, MTS4).
	 *
	 * @return the highest serial of the signatures which were verified, or null if none of them has one
	 */

	public Long getSerial() {
		Long highest = null;
		for (JWSHeader header : verifiedHeaders) {
			Object serial = header.getCustomParam("serial");
			if (serial instanceof Number && (highest == null || ((Number) serial).longValue() > highest)) {
				highest = ((Number) serial).longValue();
			}
		}
		return highest;
	}

	/**
	 * Until when the metadata is valid, according to the publisher (<code>notvalidafter</code> in the header of a signature, MTS4).
	 *
	 * @return the latest time of the signatures which were verified, as one of them is enough, or null if one of them does not expire
	 * @throws IllegalArgumentException if the time cannot be parsed, which is only possible if the verifier does not check it
	 */

	public Instant getNotValidAfter() {
		Instant latest = null;
		for (JWSHeader header : verifiedHeaders) {
			Object value = header.getCustomParam(ParticipantMetadataJwsVerifier.NOT_VALID_AFTER);
			if (value == null) {
				return null;
			}
			Instant notValidAfter = Mts8Timestamp.parse(value.toString());
			if (latest == null || notValidAfter.isAfter(latest)) {
				latest = notValidAfter;
			}
		}
		return latest;
	}

	public JWSObjectJSON getJws() {
		return jws;
	}

	/**
	 * @return headers of the signatures which were verified, never empty
	 */

	public List<JWSHeader> getVerifiedHeaders() {
		return verifiedHeaders;
	}

}
