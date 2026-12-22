export default async () => {
  return new Response(
    JSON.stringify({ ok: true, service: "crmjbseguros", route: "sync" }),
    { status: 200, headers: { "content-type": "application/json" } }
  );
};
