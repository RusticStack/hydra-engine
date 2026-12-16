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

import java.util.List;

import org.junit.Test;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

/**
 * {@code query}: the request fields, the script request it stands for, its lane and what its stored
 * results are keyed by. What the questions answer needs a program: {@code rusticquery_read} in
 * {@code examples/dt_e4.py}.
 */
public class QueryCommandTest {

	private static final JsonObject ASK = Json.of("id", "1", "action", "functions", "limit", 5);

	private static String refusedField(JsonObject req) {
		try {
			ScriptCommands.validateQuery("query", req);
		}
		catch (SessionException e) {
			assertEquals(SessionException.BAD_REQUEST, e.code());
			return Json.str(e.details(), "field");
		}
		fail("accepted: " + req);
		return null;
	}

	@Test
	public void exactlyOneRequestIsNeeded() {
		assertEquals("request", refusedField(new JsonObject()));
		assertEquals("request", refusedField(Json.of("request", ASK, "requestFile", "a.json")));
		assertEquals("request", refusedField(Json.of("request", "text")));
		assertEquals("request", refusedField(Json.of("request", new JsonArray())));
		ScriptCommands.validateQuery("query", Json.of("request", ASK));
		ScriptCommands.validateQuery("query", Json.of("requestFile", "a.json"));
	}

	@Test
	public void fieldsOfAScriptFileAreRefused() {
		assertEquals("script", refusedField(Json.of("request", ASK, "script", "X.java")));
		assertEquals("args", refusedField(Json.of("request", ASK, "args", new JsonArray())));
		assertEquals("scriptSha256",
			refusedField(Json.of("request", ASK, "scriptSha256", "0".repeat(64))));
		assertEquals("isolation", refusedField(Json.of("request", ASK, "isolation", "worker")));
		ScriptCommands.validateQuery("query", Json.of("request", ASK, "isolation", "private"));
	}

	@Test
	public void theRequestBecomesTheOneArgument() {
		JsonObject req = Json.of("cmd", "query", "program", "p1:/a.exe", "pure", true, "timeout", 9);
		req.add("request", ASK);
		JsonObject run = ScriptCommands.queryAsScript(req);
		assertEquals(List.of(Json.GSON.toJson(ASK)), Json.strings(run, "args"));
		assertFalse(run.has("request"));
		assertEquals("p1:/a.exe", Json.str(run, "program"));
		assertTrue(Json.bool(run, "pure", false));
		assertTrue("the client's request is left alone", req.has("request"));
		assertEquals(List.of("@C:/q.json"),
			Json.strings(ScriptCommands.queryAsScript(Json.of("requestFile", "C:/q.json")), "args"));
	}

	@Test
	public void itTakesTheLanesOfAScript() {
		JsonObject quick = Json.of("lane", "quick", "timeout", 30);
		assertEquals(Scheduler.Lane.QUICK, Scheduler.laneOf("query", quick, true));
		assertEquals(Scheduler.Lane.LONG, Scheduler.laneOf("query", quick, false));
		assertEquals(Scheduler.Lane.LONG, Scheduler.laneOf("query", new JsonObject(), true));
		assertTrue(OverlayCommands.overlayScoped("query"));
	}

	@Test
	public void storedResultsAreKeyedByTheCode() {
		String sha = ScriptCommands.sha256(ScriptCommands.QUERY);
		assertTrue(sha, sha.matches("[0-9a-f]{64}"));
		assertTrue(Advertised.CAPABILITIES.contains("query"));
	}
}
