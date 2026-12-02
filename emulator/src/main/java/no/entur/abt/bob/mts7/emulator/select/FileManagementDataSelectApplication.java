package no.entur.abt.bob.mts7.emulator.select;

import no.entur.abt.bob.mts7.emulator.Mts7CardResources;
import no.entur.abt.bob.mts7.emulator.SelectApplication;
import no.entur.abt.bob.mts7.emulator.StatusWords;

/**
 * Valid: the card returns the File Management Data (64) with its application-related data (6E).
 */

public class FileManagementDataSelectApplication implements SelectApplication {

	private final Mts7CardResources resources;

	public FileManagementDataSelectApplication(Mts7CardResources resources) {
		this.resources = resources;
	}

	@Override
	public byte[] command(byte[] command) {
		return StatusWords.success(Mts7CardResources.tlv(0x64, resources.getApplicationRelatedData()));
	}
}
