package no.entur.abt.bob.mts7.emulator.select;

import no.entur.abt.bob.mts7.emulator.EmulatedMts7CardResources;
import no.entur.abt.bob.mts7.emulator.SelectApplication;
import no.entur.abt.bob.mts7.emulator.StatusWords;

/**
 * Valid: the card returns the File Management Data (64) with its application-related data (6E).
 */

public class FileManagementDataSelectApplication implements SelectApplication {

	private final EmulatedMts7CardResources resources;

	public FileManagementDataSelectApplication(EmulatedMts7CardResources resources) {
		this.resources = resources;
	}

	@Override
	public byte[] command(byte[] command) {
		return StatusWords.success(EmulatedMts7CardResources.tlv(0x64, resources.getApplicationRelatedData()));
	}
}
