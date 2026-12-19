"""Offline Blastbox adapter for VioletSVG's static inspection API."""

from blastbox.contract import Detection, Record
from blastbox.worker.engine import DetonationResult
from violet_svg import SVGAnalyzer


class VioletEngine:
    name = "violetsvg"
    formats = frozenset({"svg"})

    def detonate(self, input, outdir, limits):
        analyzer = SVGAnalyzer()
        analyzer.disable_image_hashes = True
        report = analyzer.run_analysis(input.read_text(encoding="utf-8"))
        fields = {
            key: report[key]
            for key in (
                "has_script",
                "has_on_trigger",
                "has_fullscreen_foreignobject",
                "security_composite_hash",
            )
        }
        fields["width"] = report["svg_metadata"].get("width")
        return DetonationResult(
            payload=Record(type="record", fields=fields),
            artifacts=[],
            detected=Detection(
                label="svg", mime="image/svg+xml", confidence=1.0, source=self.name
            ),
        )
