package no.entur.abt.bob.mts7.simple.bulk.reader;

import static no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter.hexStringToByteArray;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;

import org.junit.jupiter.api.Test;

public class Mts7BulkInstructionTest {

	private static final byte[] COMMAND = hexStringToByteArray("00CC7F2100");

	@Test
	public void testInstructionWithoutPatternsAcceptsAnyStatusWord() {
		Mts7BulkInstruction instruction = Mts7BulkInstruction.of(COMMAND);

		assertThat(instruction.getAccept()).isEmpty();
		assertTrue(instruction.isAccepted(hexStringToByteArray("9000")));
		assertTrue(instruction.isAccepted(hexStringToByteArray("0102036A88")));
		// not even a status word
		assertTrue(instruction.isAccepted(new byte[0]));
		assertTrue(instruction.isAccepted(null));
	}

	@Test
	public void testStatusWordMustMatchOneOfThePatterns() {
		Mts7BulkInstruction instruction = Mts7BulkInstruction.of(COMMAND, "9000", "61XX");

		assertTrue(instruction.isAccepted(hexStringToByteArray("9000")));
		assertTrue(instruction.isAccepted(hexStringToByteArray("0102039000")));
		assertTrue(instruction.isAccepted(hexStringToByteArray("6100")));
		assertTrue(instruction.isAccepted(hexStringToByteArray("610A")));
		assertTrue(instruction.isAccepted(hexStringToByteArray("AABB61FF")));
		assertFalse(instruction.isAccepted(hexStringToByteArray("6A88")));
		assertFalse(instruction.isAccepted(hexStringToByteArray("9001")));
		assertFalse(instruction.isAccepted(hexStringToByteArray("6C10")));
		assertFalse(instruction.isAccepted(hexStringToByteArray("6700")));
	}

	@Test
	public void testResponseWithoutStatusWordIsNotAcceptedWhenThereAreNoPatternsToMatch() {
		Mts7BulkInstruction instruction = Mts7BulkInstruction.of(COMMAND, "9000");

		assertFalse(instruction.isAccepted(null));
		assertFalse(instruction.isAccepted(new byte[0]));
		assertFalse(instruction.isAccepted(new byte[] { (byte) 0x90 }));
	}

	@Test
	public void testPatternsAreUpperCased() {
		Mts7BulkInstruction instruction = Mts7BulkInstruction.of(COMMAND, "6d00", "61xx", "9a0b");

		assertThat(instruction.getAccept()).containsExactly("6D00", "61XX", "9A0B");
		assertTrue(instruction.isAccepted(hexStringToByteArray("6D00")));
		assertTrue(instruction.isAccepted(hexStringToByteArray("9A0B")));
	}

	@Test
	public void testWildcardInAnyPosition() {
		Mts7BulkInstruction instruction = Mts7BulkInstruction.of(COMMAND, "X0X0");

		assertTrue(instruction.isAccepted(hexStringToByteArray("9000")));
		assertTrue(instruction.isAccepted(hexStringToByteArray("1020")));
		assertTrue(instruction.isAccepted(hexStringToByteArray("F0A0")));
		// the second and the fourth digit are 0
		assertFalse(instruction.isAccepted(hexStringToByteArray("6A00")));
		assertFalse(instruction.isAccepted(hexStringToByteArray("6C10")));
		assertFalse(instruction.isAccepted(hexStringToByteArray("9001")));
	}

	@Test
	public void testPatternMustBeFourHexDigitsOrX() {
		for (String pattern : new String[] { "", "900", "90000", "90G0", "90 0", "9O00", "6-00" }) {
			assertThrows(IllegalArgumentException.class, () -> Mts7BulkInstruction.of(COMMAND, pattern), pattern);
		}
		assertThrows(IllegalArgumentException.class, () -> Mts7BulkInstruction.of(COMMAND, (String) null));
	}

	@Test
	public void testCommandMustHaveAHeader() {
		assertThrows(IllegalArgumentException.class, () -> Mts7BulkInstruction.of(new byte[] { 0x00, (byte) 0xCC, 0x7F }));
		assertThrows(IllegalArgumentException.class, () -> Mts7BulkInstruction.of(null));
	}

	@Test
	public void testCommandIsCopiedWhenItIsGivenAndWhenItIsHandedOut() {
		byte[] command = COMMAND.clone();
		Mts7BulkInstruction instruction = Mts7BulkInstruction.of(command);

		command[1] = 0x01;
		instruction.getCommand()[1] = 0x01;

		assertArrayEquals(COMMAND, instruction.getCommand());
	}

	@Test
	public void testPatternsCannotBeChanged() {
		Mts7BulkInstruction instruction = Mts7BulkInstruction.of(COMMAND, "9000");

		assertThrows(UnsupportedOperationException.class, () -> instruction.getAccept().add("6A88"));
	}

	@Test
	public void testPatternsAreCopiedWhenTheyAreGiven() {
		String[] patterns = { "9000" };
		Mts7BulkInstruction instruction = new Mts7BulkInstruction(COMMAND, Arrays.asList(patterns));

		patterns[0] = "6A88";

		assertThat(instruction.getAccept()).containsExactly("9000");
	}

	@Test
	public void testEqualsAndToString() {
		assertEquals(Mts7BulkInstruction.of(COMMAND, "9000"), Mts7BulkInstruction.of(COMMAND.clone(), "9000"));
		assertEquals(Mts7BulkInstruction.of(COMMAND, "9000").hashCode(), Mts7BulkInstruction.of(COMMAND.clone(), "9000").hashCode());
		assertNotEquals(Mts7BulkInstruction.of(COMMAND, "9000"), Mts7BulkInstruction.of(COMMAND));
		assertNotEquals(Mts7BulkInstruction.of(COMMAND, "9000"), Mts7BulkInstruction.of(hexStringToByteArray("00CC7F2101"), "9000"));
		assertEquals("00CC7F2100 accept [9000, 61XX]", Mts7BulkInstruction.of(COMMAND, "9000", "61XX").toString());
		assertEquals("00CC7F2100", Mts7BulkInstruction.of(COMMAND).toString());
	}
}
