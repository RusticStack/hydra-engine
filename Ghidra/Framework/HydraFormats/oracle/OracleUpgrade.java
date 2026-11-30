import java.io.File;

import db.DBHandle;
import ghidra.GhidraApplicationLayout;
import ghidra.framework.Application;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;
import ghidra.framework.data.OpenMode;
import ghidra.program.database.ProgramDB;
import ghidra.util.task.TaskMonitor;

/**
 * Upgrades a Program database fixture to the version the engine writes: the ProgramDB opens a
 * copy for upgrade (which runs every upgrader, including the GP-7111 LibraryUpgrader for database
 * version 34) and the result is saved as a complete new buffer file. Nothing is added or changed
 * beyond what the upgrade itself does.
 *
 * Usage: java -cp ... OracleUpgrade installDir source.gbf work.gbf out.gbf
 * (work.gbf is a scratch copy of source.gbf that is modified in place.)
 */
public class OracleUpgrade {

	public static void main(String[] a) throws Exception {
		Application.initializeApplication(new GhidraApplicationLayout(new File(a[0])),
			new HeadlessGhidraApplicationConfiguration());
		java.nio.file.Files.copy(new File(a[1]).toPath(), new File(a[2]).toPath(),
			java.nio.file.StandardCopyOption.REPLACE_EXISTING);
		db.buffers.LocalBufferFile bf = new db.buffers.LocalBufferFile(new File(a[2]), false);
		DBHandle h = new DBHandle(bf);
		ProgramDB p = new ProgramDB(h, OpenMode.UPGRADE, TaskMonitor.DUMMY, OracleUpgrade.class);
		System.out.println("stored_version=" + p.getStoredVersion());
		h.saveAs(new File(a[3]), false, TaskMonitor.DUMMY);
		p.release(OracleUpgrade.class);
		System.exit(0);
	}
}
