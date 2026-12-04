package no.entur.abt.bob.mts7.api.apdu;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter;

public class Mts7CommandLengthsTest {

	// lengths which every card must accept: the examples in MTS7

	@Test
	public void testSelectApplicationWithShortLeHasExampleLengths() {
		byte[] command = ByteArrayHexStringConverter.hexStringToByteArray("00A4040006A0000007810100");

		assertThat(Mts7CommandLengths.hasExampleLengths(command)).isTrue();
	}

	@Test
	public void testSelectApplicationWithoutLeHasExampleLengths() {
		byte[] command = ByteArrayHexStringConverter.hexStringToByteArray("00A4040006A00000078101");

		assertThat(Mts7CommandLengths.hasExampleLengths(command)).isTrue();
	}

	@Test
	public void testSelectApplicationWithExactLeHasNotExampleLengths() {
		byte[] command = ByteArrayHexStringConverter.hexStringToByteArray("00A4040006A0000007810129");

		assertThat(Mts7CommandLengths.hasExampleLengths(command)).isFalse();
	}

	@Test
	public void testSelectOfAFileHasNotExampleLengths() {
		// the same instruction, and not select application: the reader took it for one, and the verifier did not
		byte[] command = ByteArrayHexStringConverter.hexStringToByteArray("00A40000023F0000");

		assertThat(Mts7CommandLengths.hasExampleLengths(command)).isFalse();
	}

	@Test
	public void testInternalAuthenticateWithShortLeHasExampleLengths() {
		byte[] command = ByteArrayHexStringConverter
				.hexStringToByteArray("0088000020" + "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F" + "00");

		assertThat(Mts7CommandLengths.hasExampleLengths(command)).isTrue();
	}

	@Test
	public void testInternalAuthenticateWithoutLeHasNotExampleLengths() {
		byte[] command = ByteArrayHexStringConverter.hexStringToByteArray("0088000020" + "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F");

		assertThat(Mts7CommandLengths.hasExampleLengths(command)).isFalse();
	}

	@Test
	public void testInternalAuthenticateWithAKeyReferenceHasNotExampleLengths() {
		// P2 is not 00
		byte[] command = ByteArrayHexStringConverter
				.hexStringToByteArray("0088000120" + "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F" + "00");

		assertThat(Mts7CommandLengths.hasExampleLengths(command)).isFalse();
	}

	@Test
	public void testInternalAuthenticateWithExtendedLengthHasNotExampleLengths() {
		byte[] command = ByteArrayHexStringConverter
				.hexStringToByteArray("00880000000020" + "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F" + "0000");

		assertThat(Mts7CommandLengths.hasExampleLengths(command)).isFalse();
	}

	@Test
	public void testGetNextDataHasNotExampleLengths() {
		byte[] command = ByteArrayHexStringConverter.hexStringToByteArray("00CC7F2100");

		assertThat(Mts7CommandLengths.hasExampleLengths(command)).isFalse();
	}

	@Test
	public void testCommandWhoseLengthsDoNotAddUpHasNotExampleLengths() {
		// Lc says 32 bytes, and there are four
		byte[] command = ByteArrayHexStringConverter.hexStringToByteArray("0088000020" + "01020304");

		assertThat(Mts7CommandLengths.hasExampleLengths(command)).isFalse();
	}

	@Test
	public void testCommandShorterThanAHeaderHasNotExampleLengths() {
		byte[] command = ByteArrayHexStringConverter.hexStringToByteArray("00A4");

		assertThat(Mts7CommandLengths.hasExampleLengths(command)).isFalse();
	}

	// no other lengths to send the command with: a short Le of 00

	@Test
	public void testShortLeOfZeroHasNoOtherLengths() {
		byte[] command = ByteArrayHexStringConverter.hexStringToByteArray("00CC7F2100");

		assertThat(Mts7CommandLengths.hasNoOtherLengths(command)).isTrue();
	}

	@Test
	public void testExtendedLeHasOtherLengths() {
		byte[] command = ByteArrayHexStringConverter.hexStringToByteArray("00CC7F21000000");

		assertThat(Mts7CommandLengths.hasNoOtherLengths(command)).isFalse();
	}

	@Test
	public void testExactLeHasOtherLengths() {
		byte[] command = ByteArrayHexStringConverter.hexStringToByteArray("00CC7F2140");

		assertThat(Mts7CommandLengths.hasNoOtherLengths(command)).isFalse();
	}

	@Test
	public void testCommandWhoseLengthsDoNotAddUpHasOtherLengths() {
		byte[] command = ByteArrayHexStringConverter.hexStringToByteArray("0088000020" + "01020304");

		assertThat(Mts7CommandLengths.hasNoOtherLengths(command)).isFalse();
	}

	// extended length

	@Test
	public void testShortLeIsNotExtendedLength() {
		byte[] command = ByteArrayHexStringConverter.hexStringToByteArray("00CC7F2100");

		assertThat(Mts7CommandLengths.isExtendedLength(command)).isFalse();
	}

	@Test
	public void testExtendedLeIsExtendedLength() {
		byte[] command = ByteArrayHexStringConverter.hexStringToByteArray("00CC7F21000000");

		assertThat(Mts7CommandLengths.isExtendedLength(command)).isTrue();
	}

	@Test
	public void testShortLcIsNotExtendedLength() {
		byte[] command = ByteArrayHexStringConverter.hexStringToByteArray("00A4040006A0000007810100");

		assertThat(Mts7CommandLengths.isExtendedLength(command)).isFalse();
	}

	// wrong length

	@Test
	public void testWrongLength() {
		assertThat(Mts7CommandLengths.isWrongLength(ByteArrayHexStringConverter.hexStringToByteArray("6700"))).isTrue();
	}

	@Test
	public void testWrongLeIsNotWrongLength() {
		assertThat(Mts7CommandLengths.isWrongLength(ByteArrayHexStringConverter.hexStringToByteArray("6C40"))).isFalse();
	}

	@Test
	public void testWrongLengthWithDataIsNotWrongLength() {
		assertThat(Mts7CommandLengths.isWrongLength(ByteArrayHexStringConverter.hexStringToByteArray("016700"))).isFalse();
	}

}
