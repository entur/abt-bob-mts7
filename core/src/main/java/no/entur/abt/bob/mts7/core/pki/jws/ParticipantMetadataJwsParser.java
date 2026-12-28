package no.entur.abt.bob.mts7.core.pki.jws;

import java.io.IOException;
import java.util.Arrays;
import java.util.List;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.DeserializationContext;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonDeserializer;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.deser.DeserializationProblemHandler;
import com.fasterxml.jackson.databind.module.SimpleModule;
import com.nimbusds.jose.JWSObjectJSON;

import no.entur.abt.bob.api.pm.model.MtbJwkPublic;
import no.entur.abt.bob.api.pm.model.ParticipantMetadata;
import no.entur.abt.bob.mts7.core.exception.UnableToVerifyParticipantMetadataException;

/**
 * Parse participant metadata wrapped in a JWS (general JSON serialization). Parsing does not verify anything; see {@linkplain ParticipantMetadataJwsVerifier}.
 * <p>
 * What is not known is not to stop the rest, as the metadata is of all the participants: an unknown property is ignored, an unknown value is null, and a key
 * with an unknown value cannot be used.
 * <p>
 * Instances are thread safe.
 */

public class ParticipantMetadataJwsParser {

	private static final Logger LOGGER = LoggerFactory.getLogger(ParticipantMetadataJwsParser.class);

	// for a single key
	private static final ObjectMapper KEY_MAPPER = new ObjectMapper()
			.configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);

	// for the rest, where a value which is not known is null
	private static final ObjectMapper MAPPER = new ObjectMapper()
			.configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false)
			.addHandler(new UnknownEnumValueHandler())
			.registerModule(new SimpleModule().addDeserializer(MtbJwkPublic.class, new KeyDeserializer()));

	/**
	 * The values of the specification which this library does not know, such as a new type of endpoint.
	 */

	private static final class UnknownEnumValueHandler extends DeserializationProblemHandler {

		@Override
		public Object handleInstantiationProblem(DeserializationContext context, Class<?> type, Object argument, Throwable problem) throws IOException {
			if (type.isEnum()) {
				LOGGER.info("Unknown {} {} in the participant metadata", type.getSimpleName(), argument);
				return null;
			}
			return NOT_HANDLED;
		}
	}

	/**
	 * A key with a value which is not known cannot be used, as what is not understood may restrict what the key is for (the signature constraint
	 * <code>bob_sc</code>). It keeps its id, without a type, so that it is a key which is not supported, rather than one which nobody has heard of.
	 */

	private static final class KeyDeserializer extends JsonDeserializer<MtbJwkPublic> {

		@Override
		public MtbJwkPublic deserialize(JsonParser parser, DeserializationContext context) throws IOException {
			JsonNode key = parser.readValueAsTree();
			try {
				return KEY_MAPPER.treeToValue(key, MtbJwkPublic.class);
			} catch (JsonProcessingException e) {
				String kid = key.path(MtbJwkPublic.JSON_PROPERTY_KID).textValue();
				LOGGER.warn("Issuer key {} in the participant metadata cannot be used: {}", kid, e.getOriginalMessage());
				return new MtbJwkPublic().kid(kid);
			}
		}
	}

	/**
	 * @param jws JWS in general JSON serialization
	 * @return the parsed, not verified, JWS
	 * @throws UnableToVerifyParticipantMetadataException if the JWS could not be parsed
	 */

	public JWSObjectJSON parseJws(String jws) throws UnableToVerifyParticipantMetadataException {
		try {
			return JWSObjectJSON.parse(jws);
		} catch (Exception e) {
			throw new UnableToVerifyParticipantMetadataException("Unable to parse JWS", e);
		}
	}

	/**
	 * Parse the payload; only do this for a JWS which has been verified.
	 *
	 * @param jws parsed JWS
	 * @return the participants of the payload
	 * @throws UnableToVerifyParticipantMetadataException if the payload could not be parsed
	 */

	public List<ParticipantMetadata> parseParticipantMetadata(JWSObjectJSON jws) throws UnableToVerifyParticipantMetadataException {
		return parseParticipantMetadata(jws.getPayload().toBytes());
	}

	/**
	 * Parse a payload without a JWS, for example a stored payload which was verified when it was downloaded.
	 *
	 * @param payload the raw payload (a JSON array of participants)
	 * @return the participants of the payload
	 * @throws UnableToVerifyParticipantMetadataException if the payload could not be parsed
	 */

	public List<ParticipantMetadata> parseParticipantMetadata(byte[] payload) throws UnableToVerifyParticipantMetadataException {
		try {
			return Arrays.asList(MAPPER.readValue(payload, ParticipantMetadata[].class));
		} catch (Exception e) {
			throw new UnableToVerifyParticipantMetadataException("Unable to parse participant metadata", e);
		}
	}

}
