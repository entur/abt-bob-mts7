package no.entur.abt.bob.mts7.core;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.exception.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter;
import no.entur.abt.bob.mts7.emulator.ApplicationRelatedDataBuilder;

/**
 * What {@linkplain Mts7CardEnricher#checkIncomplete(byte[], byte[], boolean)} finds of a card which was not completely read, from the select application
 * response and the response to GET DATA of the application-related data: whether GET DATA may still follow, or the reader got past it.
 */

public class Mts7CardEnricherCheckIncompleteTest {

	// the 16 bytes of the application identifier: A0000007810101 + version, pid and serial
	private static final byte[] APPLICATION_IDENTIFIER = ByteArrayHexStringConverter.hexStringToByteArray("A0000007810101000A0000175F96B61D");

	// a select application response with the application identifier in the application-related data in the File Management Data
	private static final byte[] VALID = new ApplicationRelatedDataBuilder()
			.withApplicationIdentifier(APPLICATION_IDENTIFIER)
			.buildFileManagementData();

	// the application-related data with the application identifier, as GET DATA returns it
	private static final byte[] APPLICATION_RELATED_DATA = new ApplicationRelatedDataBuilder()
			.withApplicationIdentifier(APPLICATION_IDENTIFIER)
			.build();

	// application-related data with the lifecycle status, but without an application identifier
	private static final byte[] WITHOUT_APPLICATION_IDENTIFIER = new ApplicationRelatedDataBuilder()
			.withLifecycleStatus(0x00)
			.build();

	// not well-formed: an empty File Management Data, and a tag without a length
	private static final byte[] MALFORMED = ByteArrayHexStringConverter.hexStringToByteArray("640080");

	private static final byte[] EMPTY = new byte[0];

	private final Mts7CardEnricher enricher = new Mts7CardEnricher();

	@Test
	public void testSelectResponseWithoutApplicationIdentifierIsInvalidCardWhenGetDataMayFollow() {
		// application-related data which is not valid, whatever else the card would have returned
		assertThrows(InvalidCardMts7Exception.class, () -> enricher.checkIncomplete(WITHOUT_APPLICATION_IDENTIFIER, null, true));
	}

	@Test
	public void testSelectResponseWithoutApplicationIdentifierIsInvalidCardWhenGetDataCannotFollow() {
		// application-related data which is not valid, whatever else the card would have returned
		assertThrows(InvalidCardMts7Exception.class, () -> enricher.checkIncomplete(WITHOUT_APPLICATION_IDENTIFIER, null, false));
	}

	@Test
	public void testGetDataWithoutApplicationIdentifierAfterEmptySelectResponseIsInvalidCardWhenGetDataMayFollow() {
		// application-related data which is not valid, whatever else the card would have returned
		assertThrows(InvalidCardMts7Exception.class, () -> enricher.checkIncomplete(EMPTY, WITHOUT_APPLICATION_IDENTIFIER, true));
	}

	@Test
	public void testGetDataWithoutApplicationIdentifierAfterEmptySelectResponseIsInvalidCardWhenGetDataCannotFollow() {
		// application-related data which is not valid, whatever else the card would have returned
		assertThrows(InvalidCardMts7Exception.class, () -> enricher.checkIncomplete(EMPTY, WITHOUT_APPLICATION_IDENTIFIER, false));
	}

	@Test
	public void testGetDataWithoutApplicationIdentifierAfterMalformedSelectResponseIsInvalidCardWhenGetDataMayFollow() {
		// application-related data which is not valid, whatever else the card would have returned
		assertThrows(InvalidCardMts7Exception.class, () -> enricher.checkIncomplete(MALFORMED, WITHOUT_APPLICATION_IDENTIFIER, true));
	}

	@Test
	public void testGetDataWithoutApplicationIdentifierAfterMalformedSelectResponseIsInvalidCardWhenGetDataCannotFollow() {
		// application-related data which is not valid, whatever else the card would have returned
		assertThrows(InvalidCardMts7Exception.class, () -> enricher.checkIncomplete(MALFORMED, WITHOUT_APPLICATION_IDENTIFIER, false));
	}

	@Test
	public void testNothingReadIsNotInvalidCardWhenGetDataMayFollow() {
		// nothing which shows that the card is not valid: what is missing was not read
		assertDoesNotThrow(() -> enricher.checkIncomplete(null, null, true));
	}

	@Test
	public void testNothingReadIsNotInvalidCardWhenGetDataCannotFollow() {
		// nothing which shows that the card is not valid: what is missing was not read
		assertDoesNotThrow(() -> enricher.checkIncomplete(null, null, false));
	}

	@Test
	public void testEmptySelectResponseIsNotInvalidCardWhenGetDataMayFollow() {
		// nothing which shows that the card is not valid: what is missing was not read
		assertDoesNotThrow(() -> enricher.checkIncomplete(EMPTY, null, true));
	}

	@Test
	public void testEmptySelectResponseIsNotInvalidCardWhenGetDataCannotFollow() {
		// nothing which shows that the card is not valid: what is missing was not read
		assertDoesNotThrow(() -> enricher.checkIncomplete(EMPTY, null, false));
	}

	@Test
	public void testValidSelectResponseIsNotInvalidCardWhenGetDataMayFollow() {
		// nothing which shows that the card is not valid: what is missing was not read
		assertDoesNotThrow(() -> enricher.checkIncomplete(VALID, null, true));
	}

	@Test
	public void testValidSelectResponseIsNotInvalidCardWhenGetDataCannotFollow() {
		// nothing which shows that the card is not valid: what is missing was not read
		assertDoesNotThrow(() -> enricher.checkIncomplete(VALID, null, false));
	}

	@Test
	public void testMalformedSelectResponseWhichGetDataMadeUpForIsNotInvalidCardWhenGetDataMayFollow() {
		// nothing which shows that the card is not valid: what is missing was not read
		assertDoesNotThrow(() -> enricher.checkIncomplete(MALFORMED, APPLICATION_RELATED_DATA, true));
	}

	@Test
	public void testMalformedSelectResponseWhichGetDataMadeUpForIsNotInvalidCardWhenGetDataCannotFollow() {
		// nothing which shows that the card is not valid: what is missing was not read
		assertDoesNotThrow(() -> enricher.checkIncomplete(MALFORMED, APPLICATION_RELATED_DATA, false));
	}

	@Test
	public void testMalformedSelectResponseIsNotInvalidCardWhenGetDataMayFollow() {
		// GET DATA of the application-related data could still make up for it
		assertDoesNotThrow(() -> enricher.checkIncomplete(MALFORMED, null, true));
	}

	@Test
	public void testMalformedSelectResponseIsInvalidCardWhenGetDataCannotFollow() {
		// GET DATA of the application-related data can no longer make up for it
		assertThrows(InvalidCardMts7Exception.class, () -> enricher.checkIncomplete(MALFORMED, null, false));
	}
}
