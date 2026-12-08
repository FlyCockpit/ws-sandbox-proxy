import { createFileRoute, redirect } from "@tanstack/react-router";
export const Route = createFileRoute("/$lang/_app/_auth/settings/logins/$loginId")({
  staticData: { pendingShape: "detail" },
  beforeLoad: ({ params, location }) => {
    throw redirect({
      to: "/$lang/settings/tool-sign-ins/$loginId",
      params: { lang: params.lang, loginId: params.loginId },
      search: location.search,
      hash: location.hash,
      replace: true,
    });
  },
});
