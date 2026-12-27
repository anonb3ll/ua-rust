const express = require("express");
const app = express();
const notes = express.Router();

notes.route("/:id").get(show).delete(remove);
notes.post("/", save);
app.use("/api/notes", notes);
app.get("/api/search", (req, res) => res.json(find(req.query.q)));
app.listen(process.env.NOTES_PORT);
