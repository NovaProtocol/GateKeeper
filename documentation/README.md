# Documentation

Source for the GateKeeper documentation site. It is built with MkDocs and the Material theme and published to GitHub Pages by `.github/workflows/docs.yml`.

## Local build

```bash
cd documentation
pip install -r requirements.txt
mkdocs build --strict
mkdocs serve
```

The built site is written to `documentation/site/` and is not committed.
