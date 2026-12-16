package no.entur.abt.bob.mts7.emulator;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import java.util.Arrays;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter;

/**
 * The builder gives the bytes which tests had written out as hex.
 */

public class ApplicationRelatedDataBuilderTest {

	// the 16 bytes of the application identifier of the recorded card: A00000078101 + version 01, participant 000A and serial 0000175F96B61D
	private static final byte[] APPLICATION_IDENTIFIER = ByteArrayHexStringConverter.hexStringToByteArray("A0000007810101000A0000175F96B61D");

	@Test
	public void testApplicationRelatedDataOfTheRecordedCard() {
		byte[] data = new ApplicationRelatedDataBuilder()
				.withApplicationIdentifier(APPLICATION_IDENTIFIER)
				.withSignatureCounter(0x24)
				.withLifecycleStatus(0x00)
				.withExtendedLengthInformation(0x0105, 0x0102)
				.build();

		assertThat(ByteArrayHexStringConverter.toHexString(data)).isEqualTo("6E274F10A0000007810101000A0000175F96B61D7A0593030000248A01007F66080202010502020102");
	}

	@Test
	public void testFileManagementDataOfTheRecordedCard() {
		byte[] data = new ApplicationRelatedDataBuilder()
				.withApplicationIdentifier(APPLICATION_IDENTIFIER)
				.withSignatureCounter(0x24)
				.withLifecycleStatus(0x00)
				.withExtendedLengthInformation(0x0105, 0x0102)
				.buildFileManagementData();

		assertThat(ByteArrayHexStringConverter.toHexString(data))
				.isEqualTo("64296E274F10A0000007810101000A0000175F96B61D7A0593030000248A01007F66080202010502020102");
	}

	@Test
	public void testApplicationRelatedDataOfTheFidesmoCard() {
		// the lifecycle status after the extended length information, as a card of Fidesmo on a reader had it
		byte[] data = new ApplicationRelatedDataBuilder()
				.withApplicationIdentifier(ByteArrayHexStringConverter.hexStringToByteArray("A00000078101010024000114A55E1EBC"))
				.withSignatureCounter(0x1A)
				.withLifecycleStatus(0x05)
				.withExtendedLengthInformation(0x0100, 0x0100)
				.withLifecycleStatusLast()
				.build();

		assertThat(ByteArrayHexStringConverter.toHexString(data)).isEqualTo("6E274F10A00000078101010024000114A55E1EBC7A05930300001A7F660802020100020201008A0105");
	}

	@Test
	public void testApplicationRelatedDataOfTheNorwayPrototype1Card() {
		// the lifecycle status right after the application identifier, as the Norway prototype 1 card on a reader had it
		byte[] data = new ApplicationRelatedDataBuilder()
				.withApplicationIdentifier(ByteArrayHexStringConverter.hexStringToByteArray("A0000007810101004700F165B70E6CB3"))
				.withSignatureCounter(1)
				.withLifecycleStatus(0x00)
				.withExtendedLengthInformation(0x0100, 0x0100)
				.withLifecycleStatusFirst()
				.build();

		assertThat(ByteArrayHexStringConverter.toHexString(data)).isEqualTo("6E274F10A0000007810101004700F165B70E6CB38A01007A0593030000017F66080202010002020100");
	}

	@Test
	public void testLifecycleStatusFirstWithoutApplicationIdentifier() {
		byte[] data = new ApplicationRelatedDataBuilder()
				.withLifecycleStatus(0x05)
				.withSignatureCounter(0x1A)
				.withLifecycleStatusFirst()
				.build();

		assertThat(ByteArrayHexStringConverter.toHexString(data)).isEqualTo("6E0A8A01057A05930300001A");
	}

	@Test
	public void testLifecycleStatusFirstAndLastTheLastOfThemCounts() {
		// it is in one place only: where it was put last
		ApplicationRelatedDataBuilder builder = new ApplicationRelatedDataBuilder()
				.withSignatureCounter(0x1A)
				.withLifecycleStatus(0x05)
				.withExtendedLengthInformation(0x0100, 0x0100);

		String first = ByteArrayHexStringConverter.toHexString(builder.withLifecycleStatusLast().withLifecycleStatusFirst().build());
		String last = ByteArrayHexStringConverter.toHexString(builder.withLifecycleStatusFirst().withLifecycleStatusLast().build());

		assertThat(first).isEqualTo("6E158A01057A05930300001A7F66080202010002020100");
		assertThat(last).isEqualTo("6E157A05930300001A7F660802020100020201008A0105");
	}

	@Test
	public void testLifecycleStatusLastWithoutExtendedLengthInformation() {
		byte[] data = new ApplicationRelatedDataBuilder()
				.withLifecycleStatus(0x05)
				.withSignatureCounter(0x1A)
				.withLifecycleStatusLast()
				.build();

		assertThat(ByteArrayHexStringConverter.toHexString(data)).isEqualTo("6E0A7A05930300001A8A0105");
	}

	@Test
	public void testApplicationIdentifierOnly() {
		byte[] data = new ApplicationRelatedDataBuilder()
				.withApplicationIdentifier(APPLICATION_IDENTIFIER)
				.build();

		assertThat(ByteArrayHexStringConverter.toHexString(data)).isEqualTo("6E124F10A0000007810101000A0000175F96B61D");
	}

	@Test
	public void testApplicationIdentifierOnlyInFileManagementData() {
		byte[] data = new ApplicationRelatedDataBuilder()
				.withApplicationIdentifier(APPLICATION_IDENTIFIER)
				.buildFileManagementData();

		assertThat(ByteArrayHexStringConverter.toHexString(data)).isEqualTo("64146E124F10A0000007810101000A0000175F96B61D");
	}

	@Test
	public void testShorterApplicationIdentifier() {
		byte[] data = new ApplicationRelatedDataBuilder()
				.withApplicationIdentifier(Arrays.copyOf(APPLICATION_IDENTIFIER, 15))
				.buildFileManagementData();

		assertThat(ByteArrayHexStringConverter.toHexString(data)).isEqualTo("64136E114F0FA0000007810101000A0000175F96B6");
	}

	@Test
	public void testLongerApplicationIdentifier() {
		byte[] data = new ApplicationRelatedDataBuilder()
				.withApplicationIdentifier(Arrays.copyOf(APPLICATION_IDENTIFIER, 17))
				.buildFileManagementData();

		assertThat(ByteArrayHexStringConverter.toHexString(data)).isEqualTo("64156E134F11A0000007810101000A0000175F96B61D00");
	}

	@Test
	public void testEmptyApplicationIdentifier() {
		byte[] data = new ApplicationRelatedDataBuilder()
				.withApplicationIdentifier(new byte[0])
				.buildFileManagementData();

		assertThat(ByteArrayHexStringConverter.toHexString(data)).isEqualTo("64046E024F00");
	}

	@Test
	public void testApplicationIdentifierOfOneByteAndLifecycleStatus() {
		byte[] data = new ApplicationRelatedDataBuilder()
				.withApplicationIdentifier(new byte[] { 0x01 })
				.withLifecycleStatus(0x05)
				.buildFileManagementData();

		assertThat(ByteArrayHexStringConverter.toHexString(data)).isEqualTo("64086E064F01018A0105");
	}

	@Test
	public void testLifecycleStatusOnly() {
		byte[] data = new ApplicationRelatedDataBuilder()
				.withLifecycleStatus(0x00)
				.build();

		assertThat(ByteArrayHexStringConverter.toHexString(data)).isEqualTo("6E038A0100");
	}

	@Test
	public void testNothing() {
		byte[] data = new ApplicationRelatedDataBuilder().build();

		assertThat(ByteArrayHexStringConverter.toHexString(data)).isEqualTo("6E00");
	}

	@Test
	public void testLifecycleStatusOfMoreThanOneByteIsRejected() {
		ApplicationRelatedDataBuilder builder = new ApplicationRelatedDataBuilder();

		assertThatIllegalArgumentException().isThrownBy(() -> builder.withLifecycleStatus(0x100));
	}

	@Test
	public void testSignatureCounterOfMoreThanThreeBytesIsRejected() {
		ApplicationRelatedDataBuilder builder = new ApplicationRelatedDataBuilder();

		assertThatIllegalArgumentException().isThrownBy(() -> builder.withSignatureCounter(0x1000000));
	}

	@Test
	public void testApplicationIdentifierOfMoreThan127BytesIsRejected() {
		ApplicationRelatedDataBuilder builder = new ApplicationRelatedDataBuilder()
				.withApplicationIdentifier(new byte[128]);

		assertThatIllegalArgumentException().isThrownBy(() -> builder.build());
	}
}
