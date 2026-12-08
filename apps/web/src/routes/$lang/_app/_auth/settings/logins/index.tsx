import { createFileRoute, redirect } from "@tanstack/react-router";
export const Route = createFileRoute("/$lang/_app/_auth/settings/logins/")({
  staticData: { pendingShape: "list" },
  beforeLoad: ({ params, location }) => {
    throw redirect({
      to: "/$lang/settings/tool-sign-ins",
      params: { lang: params.lang },
      search: location.search,
      hash: location.hash,
      replace: true,
    });
  },
});
