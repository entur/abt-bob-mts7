package no.entur.abt.bob.mts7.core;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter;

/**
 * Which data {@linkplain Mts7CardEnricher#isWellFormed(byte[])} finds well-formed: a sequence of complete BER-TLV data objects, with padding ('00' or 'FF')
 * before, between or after them (ISO/IEC 7816-4 section 5.2.2). The outermost data objects are checked, and those in the File Management Data (64), where
 * the application-related data is.
 */

public class Mts7CardEnricherWellFormedTest {

	@Test
	public void testNothingIsWellFormed() {
		byte[] data = ByteArrayHexStringConverter.hexStringToByteArray("");

		assertTrue(Mts7CardEnricher.isWellFormed(data));
	}

	@Test
	public void testPaddingFFIsWellFormed() {
		byte[] data = ByteArrayHexStringConverter.hexStringToByteArray("FF");

		assertTrue(Mts7CardEnricher.isWellFormed(data));
	}

	@Test
	public void testPadding00AndFFIsWellFormed() {
		byte[] data = ByteArrayHexStringConverter.hexStringToByteArray("00FF");

		assertTrue(Mts7CardEnricher.isWellFormed(data));
	}

	@Test
	public void testEmptyFileManagementDataIsWellFormed() {
		byte[] data = ByteArrayHexStringConverter.hexStringToByteArray("6400");

		assertTrue(Mts7CardEnricher.isWellFormed(data));
	}

	@Test
	public void testFileManagementDataWithAnEmptyDataObjectIsWellFormed() {
		// a data object (AA) of length 0 in it
		byte[] data = ByteArrayHexStringConverter.hexStringToByteArray("6402AA00");

		assertTrue(Mts7CardEnricher.isWellFormed(data));
	}

	@Test
	public void testAnotherTemplateIsWellFormed() {
		// 6F, with a data object (84) in it
		byte[] data = ByteArrayHexStringConverter.hexStringToByteArray("6F03840100");

		assertTrue(Mts7CardEnricher.isWellFormed(data));
	}

	@Test
	public void testDataObjectsInAnotherTemplateAreNotChecked() {
		// only those in the File Management Data are: AA has no length
		byte[] data = ByteArrayHexStringConverter.hexStringToByteArray("6F01AA");

		assertTrue(Mts7CardEnricher.isWellFormed(data));
	}

	@Test
	public void testConstructedTagOfTwoBytesIsWellFormed() {
		byte[] data = ByteArrayHexStringConverter.hexStringToByteArray("7F660100");

		assertTrue(Mts7CardEnricher.isWellFormed(data));
	}

	@Test
	public void testPrimitiveTagOfTwoBytesIsWellFormed() {
		byte[] data = ByteArrayHexStringConverter.hexStringToByteArray("5F2A0201AA");

		assertTrue(Mts7CardEnricher.isWellFormed(data));
	}

	@Test
	public void testLengthOfTwoBytesIsWellFormed() {
		// 81 10: the length in the byte which follows
		byte[] data = ByteArrayHexStringConverter.hexStringToByteArray("4F811000000000000000000000000000000000");

		assertTrue(Mts7CardEnricher.isWellFormed(data));
	}

	@Test
	public void testPaddingAroundADataObjectIsWellFormed() {
		byte[] data = ByteArrayHexStringConverter.hexStringToByteArray("FF6400FF");

		assertTrue(Mts7CardEnricher.isWellFormed(data));
	}

	@Test
	public void testPaddingInTheFileManagementDataIsWellFormed() {
		byte[] data = ByteArrayHexStringConverter.hexStringToByteArray("6401FF");

		assertTrue(Mts7CardEnricher.isWellFormed(data));
	}

	@Test
	public void testTagWithoutLengthIsNotWellFormed() {
		byte[] data = ByteArrayHexStringConverter.hexStringToByteArray("64");

		assertFalse(Mts7CardEnricher.isWellFormed(data));
	}

	@Test
	public void testLengthWithoutValueIsNotWellFormed() {
		byte[] data = ByteArrayHexStringConverter.hexStringToByteArray("6401");

		assertFalse(Mts7CardEnricher.isWellFormed(data));
	}

	@Test
	public void testValueShorterThanItsLengthIsNotWellFormed() {
		byte[] data = ByteArrayHexStringConverter.hexStringToByteArray("6402AA");

		assertFalse(Mts7CardEnricher.isWellFormed(data));
	}

	@Test
	public void testTagWithoutItsSecondByteIsNotWellFormed() {
		// 7F says that the tag has another byte
		byte[] data = ByteArrayHexStringConverter.hexStringToByteArray("7F");

		assertFalse(Mts7CardEnricher.isWellFormed(data));
	}

	@Test
	public void testTagOfTwoBytesWithoutLengthIsNotWellFormed() {
		byte[] data = ByteArrayHexStringConverter.hexStringToByteArray("7F66");

		assertFalse(Mts7CardEnricher.isWellFormed(data));
	}

	@Test
	public void testIndefiniteLengthIsNotWellFormed() {
		// 80: a length in no bytes
		byte[] data = ByteArrayHexStringConverter.hexStringToByteArray("6480");

		assertFalse(Mts7CardEnricher.isWellFormed(data));
	}

	@Test
	public void testLengthOfMoreThanFourBytesIsNotWellFormed() {
		// 85: a length in the five bytes which follow
		byte[] data = ByteArrayHexStringConverter.hexStringToByteArray("6485000000000000");

		assertFalse(Mts7CardEnricher.isWellFormed(data));
	}

	@Test
	public void testOverflowingLengthIsNotWellFormed() {
		// 84 80000000: longer than any data
		byte[] data = ByteArrayHexStringConverter.hexStringToByteArray("648480000000");

		assertFalse(Mts7CardEnricher.isWellFormed(data));
	}

	@Test
	public void testTagWithoutLengthAfterADataObjectIsNotWellFormed() {
		// a data object (01), and then a tag (05) without a length
		byte[] data = ByteArrayHexStringConverter.hexStringToByteArray("0102030405");

		assertFalse(Mts7CardEnricher.isWellFormed(data));
	}

	@Test
	public void testTagWithoutLengthInTheFileManagementDataIsNotWellFormed() {
		byte[] data = ByteArrayHexStringConverter.hexStringToByteArray("6401AA");

		assertFalse(Mts7CardEnricher.isWellFormed(data));
	}

	@Test
	public void testDataObjectLongerThanTheFileManagementDataIsNotWellFormed() {
		byte[] data = ByteArrayHexStringConverter.hexStringToByteArray("64026E05");

		assertFalse(Mts7CardEnricher.isWellFormed(data));
	}

	@Test
	public void testDataObjectLongerThanTheFileManagementDataAfterPaddingIsNotWellFormed() {
		byte[] data = ByteArrayHexStringConverter.hexStringToByteArray("6403FF6E05");

		assertFalse(Mts7CardEnricher.isWellFormed(data));
	}
}
