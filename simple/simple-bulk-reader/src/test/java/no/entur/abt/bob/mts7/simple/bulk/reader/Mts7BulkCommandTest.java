package no.entur.abt.bob.mts7.simple.bulk.reader;

import static no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter.hexStringToByteArray;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

public class Mts7BulkCommandTest {

	private static final byte[] GET_NEXT_DATA = hexStringToByteArray("00CC7F2100");

	// also what is not a response at all
	private static final byte[][] NOT_9000 = { hexStringToByteArray("6102"), hexStringToByteArray("6A88"), hexStringToByteArray("9001"),
			hexStringToByteArray("9100"), hexStringToByteArray("90009001"), hexStringToByteArray("90"), new byte[0], null };

	@Test
	public void testExpectedStatus() {
		Mts7BulkCommand command = new Mts7BulkCommand(GET_NEXT_DATA, 0x9000);

		assertArrayEquals(GET_NEXT_DATA, command.getCommand());
		assertTrue(command.hasExpectedStatus());
		assertEquals(0x9000, command.getExpectedStatus());
		assertTrue(command.isExpected(hexStringToByteArray("9000")));
		// it is the last two bytes of the response
		assertTrue(command.isExpected(hexStringToByteArray("61029000")));
		for (byte[] response : NOT_9000) {
			assertFalse(command.isExpected(response));
		}
	}

	@Test
	public void testNoExpectedStatus() {
		Mts7BulkCommand command = new Mts7BulkCommand(GET_NEXT_DATA);

		assertArrayEquals(GET_NEXT_DATA, command.getCommand());
		assertFalse(command.hasExpectedStatus());
		assertThrows(IllegalStateException.class, command::getExpectedStatus);
		assertTrue(command.isExpected(hexStringToByteArray("9000")));
		for (byte[] response : NOT_9000) {
			assertTrue(command.isExpected(response));
		}
	}

	@Test
	public void testAnyStatusWordCanBeExpected() {
		for (int status : new int[] { 0x0000, 0x6102, 0x61FF, 0x6A88, 0x90FF, 0xFFFF }) {
			Mts7BulkCommand command = new Mts7BulkCommand(GET_NEXT_DATA, status);

			assertTrue(command.hasExpectedStatus());
			assertEquals(status, command.getExpectedStatus());
			assertTrue(command.isExpected(new byte[] { 0x01, (byte) (status >> 8), (byte) status }));
			assertFalse(command.isExpected(hexStringToByteArray("9000")));
		}
	}

	@Test
	public void testExpectedStatusIsTwoBytes() {
		// a short is negative for 9000
		for (int status : new int[] { -1, 0x10000, (short) 0x9000 }) {
			assertThrows(IllegalArgumentException.class, () -> new Mts7BulkCommand(GET_NEXT_DATA, status));
		}
	}
}
