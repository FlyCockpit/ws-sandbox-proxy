import { createFileRoute, redirect } from "@tanstack/react-router";
export const Route = createFileRoute("/$lang/_app/_auth/settings/logins/sessions/$sessionId")({
  staticData: { pendingShape: "detail" },
  beforeLoad: ({ params, location }) => {
    throw redirect({
      to: "/$lang/settings/tool-sign-ins/sessions/$sessionId",
      params: { lang: params.lang, sessionId: params.sessionId },
      search: location.search,
      hash: location.hash,
      replace: true,
    });
  },
});
