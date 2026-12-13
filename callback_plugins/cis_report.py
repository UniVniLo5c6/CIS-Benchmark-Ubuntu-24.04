from ansible.plugins.callback import CallbackBase
from ansible.utils.color import stringc


DOCUMENTATION = r'''
callback: cis_report
type: stdout
short_description: Display CIS Benchmark results
'''


class CallbackModule(CallbackBase):

    CALLBACK_VERSION = 2.0
    CALLBACK_TYPE = "stdout"
    CALLBACK_NAME = "cis_report"

    def v2_playbook_on_play_start(self, play):
        self._display.display(
            "\n========== {} ==========".format(
                play.get_name()
            ),
            color="cyan"
        )

    def v2_runner_on_ok(self, result):

        task = result._task.get_name()
        data = result._result

        # Audit and Re-audit
        if task.endswith("Display CIS rule result"):

            message = " ".join(
                str(data.get("msg", "")).split()
            )

            colors = {
                "[PASS]": "green",
                "[FAIL]": "red",
                "[ERROR]": "yellow"
            }

            status = message.split(" ", 1)[0]

            if status not in colors:
                self._display.display(message)
                return

            self._display.display(
                stringc(status, colors[status])
                + message[len(status):]
            )

        # Remediation
        elif task.endswith("Display CIS remediation result"):

            message = " ".join(
                str(data.get("msg", "")).split()
            )

            colors = {
                "[SKIP]": "cyan",
                "[FIXED]": "green",
                "[FAILED]": "red",
                "[ERROR]": "yellow"
            }

            status = message.split(" ", 1)[0]

            self._display.display(
                stringc(status, colors.get(status, "white"))
                + message[len(status):]
            )
        elif task.endswith("Display CIS manual result"):

            colors = {
                "[PASS]": "green",
                "[FAIL]": "red",
                "[ERROR]": "yellow",
                "[PENDING]": "cyan"
            }

            for entry in data.get("results", [data]):
                message = str(entry.get("msg", ""))

                if not message:
                    continue

                status = message.split(" ", 1)[0]

                self._display.display(
                    stringc(status, colors.get(status, "white"))
                    + message[len(status):]
                )
        # Audit summary
        elif task.endswith("Display CIS report summary"):

            self._display.display(
                "\n========== SUMMARY ==========",
                color="cyan"
            )

            for line in data.get("msg", []):
                self._display.display(str(line))

    def v2_runner_on_failed(self, result, ignore_errors=False):

        self._display.display(
            "[TASK ERROR] {} | {} | {}".format(
                result._host.get_name(),
                result._task.get_name(),
                result._result.get("msg", "Unknown error")
            ),
            color="red"
        )

    def v2_runner_on_unreachable(self, result):

        self._display.display(
            "[UNREACHABLE] {} | {}".format(
                result._host.get_name(),
                result._result.get("msg", "SSH connection failed")
            ),
            color="red"
        )
