package no.entur.abt.bob.mts7.api.apdu;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter;

/**
 * Whether a command is of the extended form, for each of the cases of ISO/IEC 7816-3 section 12.1.3.
 */

public class CommandAPDUExtendedLengthTest {

	@Test
	public void testHeaderOnlyIsNotExtended() {
		// case 1
		CommandAPDU command = new CommandAPDU(ByteArrayHexStringConverter.hexStringToByteArray("00C00000"));

		assertThat(command.isExtendedLength()).isFalse();
	}

	@Test
	public void testShortLeIsNotExtended() {
		// case 2S
		CommandAPDU command = new CommandAPDU(ByteArrayHexStringConverter.hexStringToByteArray("00C0000000"));

		assertThat(command.isExtendedLength()).isFalse();
	}

	@Test
	public void testShortLcIsNotExtended() {
		// case 3S
		CommandAPDU command = new CommandAPDU(ByteArrayHexStringConverter.hexStringToByteArray("00A4040006A00000078101"));

		assertThat(command.isExtendedLength()).isFalse();
	}

	@Test
	public void testShortLcAndLeIsNotExtended() {
		// case 4S
		CommandAPDU command = new CommandAPDU(ByteArrayHexStringConverter.hexStringToByteArray("00A4040006A0000007810100"));

		assertThat(command.isExtendedLength()).isFalse();
	}

	@Test
	public void testExtendedLeIsExtended() {
		// case 2E
		CommandAPDU command = new CommandAPDU(ByteArrayHexStringConverter.hexStringToByteArray("00C00000000000"));

		assertThat(command.isExtendedLength()).isTrue();
	}

	@Test
	public void testExtendedLcIsExtended() {
		// case 3E
		CommandAPDU command = new CommandAPDU(ByteArrayHexStringConverter.hexStringToByteArray("00A40400000006A00000078101"));

		assertThat(command.isExtendedLength()).isTrue();
	}

	@Test
	public void testExtendedLcAndLeIsExtended() {
		// case 4E
		CommandAPDU command = new CommandAPDU(ByteArrayHexStringConverter.hexStringToByteArray("00A40400000006A000000781010000"));

		assertThat(command.isExtendedLength()).isTrue();
	}

	@Test
	public void testExtendedLeForWhatAShortLeCouldAskForIsExtended() {
		// the encoding counts: Ne 64, which a short Le could also ask for
		CommandAPDU command = new CommandAPDU(ByteArrayHexStringConverter.hexStringToByteArray("00C00000000040"));

		assertThat(command.isExtendedLength()).isTrue();
		assertThat(command.getNe()).isEqualTo(64);
	}
}
