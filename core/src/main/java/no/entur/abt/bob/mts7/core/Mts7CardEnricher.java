package no.entur.abt.bob.mts7.core;

import no.entur.abt.bob.mts7.api.LifecycleStatus;
import no.entur.abt.bob.mts7.api.Mts7Card;
import java.util.Arrays;

import no.entur.abt.bob.mts7.api.exception.InsufficientCardCommandsException;
import no.entur.abt.bob.mts7.api.exception.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.api.exception.MalformedCardResponseException;
import no.entur.abt.bob.mts7.api.exception.ReaderMts7Exception;
import no.entur.tlv.parser.LenientTlvPullParser;

/**
 * Enrich a card with its application-related data (6E), from the select application response or from GET DATA of it: the application identifier (version,
 * participant identifier and serial), which is required, and the signature counter, the lifecycle status and the maximum APDU lengths, if present.
 * <p>
 * The data comes from the card, so anything wrong with it is a problem on the card side: {@linkplain InvalidCardMts7Exception}. That there is none is a problem
 * with the reader, which can always retrieve it: {@linkplain InsufficientCardCommandsException}. The parsing does not fail with any other exception: a
 * {@linkplain RuntimeException} would be a bug, so it is not turned into a problem of the card.
 * <p>
 * Instances are thread safe, so a single instance can be shared by all threads. The cards are not, so a card must only be enriched by one thread at a time.
 */

public class Mts7CardEnricher {

	public static final int FILE_MANAGEMENT_TEMPLATE = 0x64;
	public static final int APPLICATION_RELATED_DATA = 0x6E;
	public static final int APPLICATION_IDENTIFIER = 0x4F;
	public static final int SECURITY_SUPPORT_DATA = 0x7A;
	public static final int LIFECYCLE_STATUS_BYTE = 0x8A;
	public static final int DIGITAL_SIGNATURE_COUNTER = 0x93;
	public static final int EXTENDED_LENGTH_INFORMATION = 0x7F66;
	public static final int MAXIMUM_APDU_LENGTH = 0x02;
	public static final int CARDHOLDER_CERTIFICATES = 0x7F21;

	/**
	 * Length of the application identifier: the 6 bytes of the AID (A0 00 00 07 81 01) which precede the version (1 byte), the participant identifier (2 bytes)
	 * and the serial (7 bytes) (MTS7 section 3.1.2).
	 */

	protected static final int APPLICATION_IDENTIFIER_LENGTH = 6 + 1 + 2 + 7;

	// what was found of the application-related data (6E)
	private static final int NOT_FOUND = 0;
	private static final int INVALID = 1;
	private static final int VALID = 2;

	/**
	 * Enrich the card with its application-related data (6E): from the File Management Data in the select application response, or, as a card need not return
	 * it there (MTS7 section 4.1.1), from the response to GET DATA of it.
	 * <p>
	 * The card is only to blame when its application-related data is malformed, or has no valid application identifier (16 bytes, starting with A0 00 00 07 81
	 * 01, MTS7 section 3.1.2). If the select application response has no application-related data, and there is no response to GET DATA of it, the reader did
	 * not retrieve it.
	 *
	 * @param card                             the card
	 * @param selectApplicationResponsePayload select application response payload, without the status word, possibly empty
	 * @param applicationRelatedDataPayload    response payload of GET DATA of the application-related data (6E), without the status word, or null if none
	 * @throws InvalidCardMts7Exception          if the application-related data of the card is malformed, or has no valid application identifier, or the select
	 *                                           application response is malformed and there is no response to GET DATA (a problem on the card side)
	 * @throws InsufficientCardCommandsException if there is no application-related data, as the reader did not retrieve it (a problem with the reader)
	 */

	public void enrich(Mts7Card card, byte[] selectApplicationResponsePayload, byte[] applicationRelatedDataPayload)
			throws InvalidCardMts7Exception, InsufficientCardCommandsException {
		if (!enrich(card, selectApplicationResponsePayload, applicationRelatedDataPayload, false)) {
			// empty, or without the application-related data, which the card need not return here
			throw new InsufficientCardCommandsException(
					"No application-related data (6E) in the select application response, and no GET DATA of it (MTS7 section 4.1.1)");
		}
	}

	/**
	 * Check the application-related data (6E) of a card which was not completely read, for what already shows that the card is not valid, whatever the rest of
	 * it would have been: then the card is to blame for that, rather than the reader for not reading the rest. That is application-related data which is
	 * malformed or has no valid application identifier, and a select application response which is malformed, unless the response to GET DATA of the
	 * application-related data, which would make up for it, may still have come. That there is no application-related data is not.
	 *
	 * @param selectApplicationResponsePayload select application response payload, without the status word, or null if it was not read
	 * @param applicationRelatedDataPayload    response payload of GET DATA of the application-related data (6E), without the status word, or null if none
	 * @param getDataMayFollow                 whether the reader may not yet have sent GET DATA of the application-related data. It does so before GET (NEXT)
	 *                                         DATA of the MTB, so this is true if the reader did not get that far.
	 * @throws InvalidCardMts7Exception if what was read shows that the card is not valid (a problem on the card side)
	 */

	public void checkIncomplete(byte[] selectApplicationResponsePayload, byte[] applicationRelatedDataPayload, boolean getDataMayFollow)
			throws InvalidCardMts7Exception {
		enrich(new Mts7Card(), selectApplicationResponsePayload, applicationRelatedDataPayload, getDataMayFollow);
	}

	/**
	 * Enrich the card with the application-related data which there is.
	 *
	 * @param getDataMayFollow whether the response to GET DATA of the application-related data may still come, so that a select application response which is
	 *                         malformed does not yet show that the card is not valid
	 * @return true if the card was enriched, false if there is no application-related data
	 * @throws InvalidCardMts7Exception if the application-related data is malformed or has no valid application identifier, or the select application response
	 *                                  is malformed and there is no response to GET DATA of it, which could make up for it (a problem on the card side)
	 */

	private boolean enrich(Mts7Card card, byte[] selectApplicationResponsePayload, byte[] applicationRelatedDataPayload, boolean getDataMayFollow)
			throws InvalidCardMts7Exception {
		if (selectApplicationResponsePayload != null) {
			int fromSelect = parseTemplates(card, newParser(selectApplicationResponsePayload));
			if (fromSelect == VALID) {
				return true;
			}
			if (fromSelect == INVALID) {
				throw new InvalidCardMts7Exception("Missing or malformed application identifier in the select application response");
			}
		}
		if (applicationRelatedDataPayload != null) {
			// the response is the TLV coded 6E (MTS7 section 4.1.2)
			if (parseTemplates(card, newParser(applicationRelatedDataPayload)) != VALID) {
				throw new InvalidCardMts7Exception("Missing or malformed application identifier in the application-related data");
			}
			return true;
		}
		if (!getDataMayFollow && selectApplicationResponsePayload != null && !isWellFormed(selectApplicationResponsePayload)) {
			// whatever is wrong with the response, it came from the card
			throw new InvalidCardMts7Exception("Malformed select application response");
		}
		return false;
	}

	/**
	 * Enrich the card with the payload of the select application response alone.
	 *
	 * @param card                             the card
	 * @param selectApplicationResponsePayload response payload, without the status word
	 * @throws InvalidCardMts7Exception          if the application-related data in the response is malformed, or has no valid application identifier (a problem
	 *                                           on the card side)
	 * @throws InsufficientCardCommandsException if the response has no application-related data, which the reader then should have retrieved with GET DATA
	 */

	public void enrichSelectApplicationResponsePayload(Mts7Card card, byte[] selectApplicationResponsePayload)
			throws InvalidCardMts7Exception, InsufficientCardCommandsException {
		enrich(card, selectApplicationResponsePayload, null);
	}

	/**
	 * Enrich the card with the select application response alone.
	 *
	 * @param card                      the card
	 * @param selectApplicationResponse response APDU, with the status word
	 * @throws InvalidCardMts7Exception if the application-related data in the response is malformed, or has no valid application identifier (a problem on the
	 *                                  card side)
	 * @throws ReaderMts7Exception      if the response has no application-related data, which the reader then should have retrieved with GET DATA
	 *                                  ({@linkplain InsufficientCardCommandsException}), or is shorter than its status word
	 *                                  ({@linkplain MalformedCardResponseException})
	 */

	public void enrichSelectApplicationResponseApdu(Mts7Card card, byte[] selectApplicationResponse) throws InvalidCardMts7Exception, ReaderMts7Exception {
		if (selectApplicationResponse == null || selectApplicationResponse.length < 2) {
			// a card always responds with a status word
			throw new MalformedCardResponseException(
					"Malformed select application response: " + (selectApplicationResponse == null ? "missing" : selectApplicationResponse.length + " bytes"));
		}
		enrich(card, Arrays.copyOf(selectApplicationResponse, selectApplicationResponse.length - 2), null);
	}

	/**
	 * A parser of the BER-TLV data objects in data, which skips padding ('00' or 'FF') before, between and after them (ISO/IEC 7816-4 section 5.2.2), as the
	 * readers do, so that they find the same data objects. It stops at the first data object which is malformed (see
	 * {@linkplain LenientTlvPullParser#isMalformed()}). The payload parsers have the same settings.
	 *
	 * @param data the data
	 * @return the parser
	 */

	protected static LenientTlvPullParser newParser(byte[] data) {
		// the parser is stateful, and cheap to create
		LenientTlvPullParser pullParser = new LenientTlvPullParser(data);
		pullParser.setPaddingFF(true);
		return pullParser;
	}

	/**
	 * Check that data is a sequence of complete BER-TLV data objects, possibly with padding ('00' or 'FF') before, between or after them (ISO/IEC 7816-4
	 * section 5.2.2). The outermost data objects are checked, and those in the File Management Data (64), where the application-related data is.
	 *
	 * @param data the data
	 * @return whether the data is well-formed
	 */

	static boolean isWellFormed(byte[] data) {
		LenientTlvPullParser pullParser = newParser(data);
		do {
			int tag = pullParser.nextTag();
			if (tag == -1) {
				break;
			}
			if (tag == FILE_MANAGEMENT_TEMPLATE) {
				LenientTlvPullParser fileManagementData = pullParser.parseTagLengthValuePayload();
				do {
					// read them all: to the end, or to the first which is malformed
				} while (fileManagementData.nextTag() != -1);

				if (fileManagementData.isMalformed()) {
					return false;
				}
			}
		} while (true);
		return !pullParser.isMalformed();
	}

	/**
	 * Parse the File Management Data (64) with the application-related data (6E) in it, or the application-related data itself.
	 *
	 * @return whether, and how, the application-related data was found
	 */

	protected int parseTemplates(Mts7Card card, LenientTlvPullParser pullParser) {
		int status = NOT_FOUND;
		do {
			int tag = pullParser.nextTag();
			if (tag == -1) {
				break;
			}
			if (tag == FILE_MANAGEMENT_TEMPLATE) {
				status = Math.max(status, parseFileManagementTemplate(card, pullParser.parseTagLengthValuePayload()));
			} else if (tag == APPLICATION_RELATED_DATA) {
				status = Math.max(status, parseApplicationRelatedData(card, pullParser.parseTagLengthValuePayload()) ? VALID : INVALID);
			}
		} while (true);
		return status;
	}

	private int parseFileManagementTemplate(Mts7Card card, LenientTlvPullParser payloadParser) {
		int status = NOT_FOUND;
		do {
			int tag = payloadParser.nextTag();
			if (tag == -1) {
				break;
			}
			if (tag == APPLICATION_RELATED_DATA) {
				status = Math.max(status, parseApplicationRelatedData(card, payloadParser.parseTagLengthValuePayload()) ? VALID : INVALID);
			}
		} while (true);
		return status;
	}

	/**
	 * Parse the value of the application-related data (6E).
	 *
	 * @param card          the card
	 * @param payloadParser parser of the value
	 * @return whether a valid application identifier was found
	 */

	protected boolean parseApplicationRelatedData(Mts7Card card, LenientTlvPullParser payloadParser) {
		boolean applicationIdentifier = false;
		do {
			int tag = payloadParser.nextTag();
			if (tag == -1) {
				break;
			}
			switch (tag) {
			case APPLICATION_IDENTIFIER: {
				byte[] payload = payloadParser.getPayload();

				if (!isApplicationIdentifier(payload)) {
					// not an application identifier of MTS7; ignore it
					break;
				}

				// Version – This version, one byte; 0x01
				int version = payload[6] & 0xFF;

				// PID – Participant Identifier, two bytes, big endian byte order
				int pid = ((payload[7] & 0xFF) << 8) + (payload[8] & 0xFF);

				// Serial – Serial number of the PICC, 7 bytes. It set by the issuer and SHOULD be discontinuous to preclude guessing. The serial number MAY be
				// printed on the token and used as a reference for the token. In the conversion between the byte and integer format, big endian byte order
				// SHALL be used.

				byte[] serial = new byte[7];
				System.arraycopy(payload, 9, serial, 0, 7);

				card.setVersion(version);
				card.setParticipantIdentifier(pid);
				card.setSerial(serial);

				applicationIdentifier = true;
				break;
			}
			case SECURITY_SUPPORT_DATA: {
				parseSecuritySupportData(card, payloadParser.parseTagLengthValuePayload());
				break;
			}
			case LIFECYCLE_STATUS_BYTE: {
				if (payloadParser.getBufferPayloadLength() < 1) {
					// there is no status byte; the byte at the offset belongs to something else
					break;
				}
				int code = payloadParser.getBuffer()[payloadParser.getBufferPayloadOffset()] & 0xFF;

				card.setLifecycleStatus(LifecycleStatus.parse(code));

				break;
			}
			case EXTENDED_LENGTH_INFORMATION: {
				parseExtendedLengthInformation(card, payloadParser.parseTagLengthValuePayload());

				break;
			}
			default:
			}
		} while (true);
		return applicationIdentifier;
	}

	/**
	 * @return true if the payload is an application identifier of MTS7: of its length, and starting with the RID and the application (A0 00 00 07 81 01), which
	 *         the application is selected with (MTS7 section 3.1.2)
	 */

	private static boolean isApplicationIdentifier(byte[] payload) {
		if (payload.length != APPLICATION_IDENTIFIER_LENGTH) {
			return false;
		}
		byte[] prefix = Mts7ApduPayloadsFactory.APPLICATION_IDENTIFIER;
		for (int i = 0; i < prefix.length; i++) {
			if (payload[i] != prefix[i]) {
				return false;
			}
		}
		return true;
	}

	private void parseSecuritySupportData(Mts7Card card, LenientTlvPullParser payloadParser) {
		do {
			int tag = payloadParser.nextTag();
			if (tag == -1) {
				break;
			}
			if (tag == DIGITAL_SIGNATURE_COUNTER) {
				Integer value = readUnsignedIntPayload(payloadParser);
				if (value != null) {
					card.setSignatureCounter(value);
				}
			}
		} while (true);
	}

	private void parseExtendedLengthInformation(Mts7Card card, LenientTlvPullParser payloadParser) {
		int index = 0;
		do {
			int tag = payloadParser.nextTag();
			if (tag == -1) {
				break;
			}
			if (tag == MAXIMUM_APDU_LENGTH) {
				Integer value = readUnsignedIntPayload(payloadParser);
				if (value != null) {
					if (index == 0) {
						card.setMaximumCommandApduLength(value);
					} else if (index == 1) {
						card.setMaximumResponseApduLength(value);
					}
				}
				index++;
			}
		} while (true);
	}

	private static Integer readUnsignedIntPayload(LenientTlvPullParser payloadParser) {
		int length = payloadParser.getBufferPayloadLength();
		if (length <= 0) {
			return null;
		}
		byte[] buffer = payloadParser.getBuffer();
		int offset = payloadParser.getBufferPayloadOffset();

		int value = 0;
		for (int i = 0; i < length; i++) {
			if (value > (Integer.MAX_VALUE >>> 8)) {
				return null;
			}
			value = (value << 8) | (buffer[offset + i] & 0xFF);
		}
		return value;
	}

}
