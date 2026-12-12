// Raw overrides stay empty when the project inherits global configuration.
export function projectForm(project) {
  return {
    name: project.name,
    description: project.description || '',
    port: String(project.http_port),
    bind: project.bind_addr ?? '',
    connectHost: project.connect_host ?? '',
    username: project.username,
    password: '',
  };
}

export function projectPayload(form) {
  return {
    name: form.name,
    description: form.description,
    ...(form.port.trim() ? {port: Number(form.port)} : {}),
    bind: form.bind.trim(),
    connect_host: form.connectHost.trim(),
    ...(form.username.trim() ? {username: form.username.trim()} : {}),
    ...(form.password ? {password: form.password} : {}),
  };
}
