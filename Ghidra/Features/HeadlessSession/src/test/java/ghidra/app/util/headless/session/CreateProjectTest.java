/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package ghidra.app.util.headless.session;

import static org.junit.Assert.*;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.*;
import org.junit.rules.TemporaryFolder;

import com.google.gson.JsonObject;

import ghidra.framework.store.LockException;

/**
 * {@code create_project}: request validation, the existing-project conflict, the directory that
 * cannot be made, the cleanup of a failed creation and the answer. The project files are made by
 * a stand-in {@link ProjectCommands.ProjectMaker}; the real one is Ghidra's create path.
 */
public class CreateProjectTest {

	@Rule
	public TemporaryFolder tmp = new TemporaryFolder();

	/** Writes what Ghidra's create path writes: the marker file and the project folder. */
	private static final ProjectCommands.ProjectMaker FAKE = (dir, name) -> {
		Files.writeString(new File(dir, name + ".gpr").toPath(), "");
		Files.createDirectories(new File(dir, name + ".rep/idata").toPath());
	};

	private static JsonObject req(Object... kv) {
		return Json.of(kv);
	}

	private static SessionException refusal(Runnable r) {
		try {
			r.run();
		}
		catch (SessionException e) {
			return e;
		}
		fail("expected a SessionException");
		return null;
	}

	private ProjectCommands.CreateTarget target(File dir, String name) {
		return ProjectCommands.createTarget(true, req("directory", dir.getPath(), "name", name));
	}

	@Test
	public void createsTheProjectAndTheMissingDirectory() throws Exception {
		File dir = new File(tmp.getRoot(), "a/b/project");
		JsonObject r = ProjectCommands.create(target(dir, "analysis"), FAKE);
		assertTrue(r.get("created").getAsBoolean());
		assertEquals(new File(dir, "analysis.gpr").getPath(), r.get("path").getAsString());
		assertEquals(dir.getPath(), r.get("directory").getAsString());
		assertEquals("analysis", r.get("name").getAsString());
		assertTrue(r.get("directoryCreated").getAsBoolean());
		assertTrue(new File(dir, "analysis.gpr").isFile());
	}

	@Test
	public void anExistingDirectoryIsUsedAsItIs() throws Exception {
		File dir = tmp.newFolder("here");
		JsonObject r = ProjectCommands.create(target(dir, "analysis"), FAKE);
		assertFalse(r.get("directoryCreated").getAsBoolean());
	}

	@Test
	public void theDirectoryIsMadeAbsoluteAndNormalized() {
		ProjectCommands.CreateTarget t = ProjectCommands.createTarget(true,
			req("directory", "x/../y", "name", "analysis"));
		assertTrue(t.directory().isAbsolute());
		assertEquals(new File("y").getAbsoluteFile().toPath().normalize().toFile(), t.directory());
	}

	@Test
	public void anExistingGprIsAConflictAndNothingIsTouched() throws Exception {
		File dir = tmp.newFolder("p");
		File gpr = new File(dir, "analysis.gpr");
		Files.writeString(gpr.toPath(), "keep");
		AtomicInteger calls = new AtomicInteger();
		SessionException e = refusal(() -> ProjectCommands.create(target(dir, "analysis"),
			(d, n) -> calls.incrementAndGet()));
		assertEquals(SessionException.CONFLICT, e.code());
		assertTrue(e.getMessage(), e.getMessage().startsWith("project already exists: "));
		assertEquals(gpr.getPath(), e.details().get("gpr").getAsString());
		assertEquals("open_project", e.details().get("suggest").getAsString());
		assertEquals(0, calls.get());
		assertEquals("keep", Files.readString(gpr.toPath()));
	}

	@Test
	public void anExistingRepWithoutGprIsAConflictToo() throws Exception {
		File dir = tmp.newFolder("p");
		assertTrue(new File(dir, "analysis.rep").mkdir());
		SessionException e = refusal(() -> ProjectCommands.create(target(dir, "analysis"), FAKE));
		assertEquals(SessionException.CONFLICT, e.code());
		assertFalse(new File(dir, "analysis.gpr").exists());
	}

	@Test
	public void aSecondCreateOfTheSameProjectIsAConflict() throws Exception {
		File dir = new File(tmp.getRoot(), "twice");
		ProjectCommands.create(target(dir, "analysis"), FAKE);
		SessionException e = refusal(() -> ProjectCommands.create(target(dir, "analysis"), FAKE));
		assertEquals(SessionException.CONFLICT, e.code());
	}

	@Test
	public void aDirectoryThatCannotBeMadeFails() throws Exception {
		File file = tmp.newFile("plain-file");
		File dir = new File(file, "below");
		SessionException e = refusal(() -> ProjectCommands.create(target(dir, "analysis"), FAKE));
		assertEquals(SessionException.FAILED, e.code());
		assertEquals("cannot create " + dir.getPath(), e.getMessage());
		SessionException same = refusal(() -> ProjectCommands.create(target(file, "analysis"),
			FAKE));
		assertEquals(SessionException.FAILED, same.code());
	}

	@Test
	public void aFailedCreationRemovesWhatItBeganAndTheDirectoryItMade() throws Exception {
		File dir = new File(tmp.getRoot(), "fresh");
		SessionException e = refusal(() -> ProjectCommands.create(target(dir, "analysis"),
			(d, n) -> {
				FAKE.make(d, n);
				throw new IOException("disk full");
			}));
		assertEquals(SessionException.FAILED, e.code());
		assertTrue(e.getMessage(), e.getMessage().endsWith(": disk full"));
		assertTrue(e.getCause() instanceof IOException);
		assertFalse(new File(dir, "analysis.gpr").exists());
		assertFalse(new File(dir, "analysis.rep").exists());
		assertFalse(dir.exists());
	}

	@Test
	public void aFailedCreationKeepsADirectoryThatExisted() throws Exception {
		File dir = tmp.newFolder("kept");
		Files.writeString(new File(dir, "other.txt").toPath(), "x");
		refusal(() -> ProjectCommands.create(target(dir, "analysis"), (d, n) -> {
			throw new IOException("no");
		}));
		assertTrue(new File(dir, "other.txt").isFile());
	}

	@Test
	public void aLockedProjectIsAConflict() throws Exception {
		File dir = tmp.newFolder("locked");
		SessionException e = refusal(() -> ProjectCommands.create(target(dir, "analysis"),
			(d, n) -> {
				throw new LockException("held");
			}));
		assertEquals(SessionException.CONFLICT, e.code());
	}

	@Test
	public void aMakerThatLeavesNoGprFails() throws Exception {
		File dir = tmp.newFolder("empty");
		SessionException e = refusal(() -> ProjectCommands.create(target(dir, "analysis"),
			(d, n) -> {
			}));
		assertEquals(SessionException.FAILED, e.code());
		assertTrue(e.getMessage(), e.getMessage().startsWith("Ghidra created no "));
	}

	@Test
	public void missingOrMistypedFieldsAreBadRequests() {
		String dir = tmp.getRoot().getPath();
		Object[][] bad = { { "name", "analysis" }, { "directory", dir },
			{ "directory", "", "name", "analysis" }, { "directory", dir, "name", "" },
			{ "directory", 5, "name", "analysis" }, { "directory", dir, "name", null },
			{ "directory", dir, "name", true } };
		for (Object[] kv : bad) {
			SessionException e = refusal(() -> ProjectCommands.createTarget(true, req(kv)));
			assertEquals(SessionException.BAD_REQUEST, e.code());
			String field = e.details().get("field").getAsString();
			assertTrue(field, field.equals("directory") || field.equals("name"));
		}
	}

	@Test
	public void badNamesAreBadRequests() {
		String dir = tmp.getRoot().getPath();
		for (String name : new String[] { "a/b", "a\\b", "..", ".", "   ", "a:b", "a*b",
			"a?b", "a\"b", "a<b", "a|b", " lead", "trail ", "analysis.gpr", "analysis.REP" }) {
			SessionException e = refusal(() -> ProjectCommands.createTarget(true,
				req("directory", dir, "name", name)));
			assertEquals(name, SessionException.BAD_REQUEST, e.code());
			assertEquals(name, "name", e.details().get("field").getAsString());
			assertTrue(e.getMessage(), e.getMessage().startsWith("bad project name: "));
		}
	}

	@Test
	public void aProtocol2RefusalCarriesNoDetails() {
		SessionException e = refusal(() -> ProjectCommands.createTarget(false,
			req("directory", tmp.getRoot().getPath(), "name", "a/b")));
		assertEquals(SessionException.BAD_REQUEST, e.code());
		assertNull(e.details());
	}

	@Test
	public void validNamesPass() {
		String dir = tmp.getRoot().getPath();
		for (String name : new String[] { "analysis", "My Project", "a.b-c_d(1)[2]~@=" }) {
			assertEquals(name, ProjectCommands.createTarget(true,
				req("directory", dir, "name", name)).name());
		}
	}

	@Test
	public void theCommandIsAdvertisedAndQuick() {
		new ProjectCommands(null);
		assertEquals(1, Advertised.capabilities().get("createProject").getAsInt());
		assertEquals(Scheduler.Lane.QUICK,
			Scheduler.decide("create_project", new JsonObject(), true).lane());
		assertEquals(Scheduler.Lane.QUICK,
			Scheduler.decide("create_project", new JsonObject(), false).lane());
		assertTrue(HeldFiles.COMMANDS.contains("create_project"));
	}
}
